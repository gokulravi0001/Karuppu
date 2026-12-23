"""Compulsory Moderation Reason Guard & Owner DM Notifier.
Enforces a compulsory reason on moderation actions (timeout, kick, ban, channel create/delete)
even for Administrators, auto-reverts reasonless reversible actions, prompts moderators via DM,
and DMs the Server/Bot Owner with every moderation activity and its reason.
"""
import asyncio
import logging
import time
from datetime import datetime, timezone
from typing import Optional, Dict, Any, List, Union
import discord
from discord import app_commands
from discord.ext import commands
from src.config import bot_config
from src.core.security import security_manager
from src.database import db

logger = logging.getLogger("security_bot.mod_reason_guard")

AUTO_REVERT_TAG = "Auto-reverted: Compulsory reason missing"
MOD_CMD_TAG = "[Karuppu /mod"


class CompulsoryModReason(commands.Cog):
    """Monitors and enforces compulsory reasons on moderation & channel actions, DMing the Owner."""

    def __init__(self, bot: commands.Bot):
        self.bot = bot
        # mod_user_id -> {"guild_id": int, "guild_name": str, "action": str, "target": str, "reverted": bool, "expires_at": float}
        self.pending_dm_reasons: Dict[int, Dict[str, Any]] = {}

    @staticmethod
    def is_valid_reason(reason: Optional[str]) -> bool:
        """Checks whether a moderation reason is present and meaningful (>= 3 non-whitespace chars)."""
        if not reason:
            return False
        cleaned = reason.strip()
        if len(cleaned) < 3:
            return False
        if cleaned.lower() in {"none", "null", "n/a", "na", "nil", "no reason", "...", "---"}:
            return False
        return True

    async def _get_owner_recipients(self, guild: discord.Guild) -> List[discord.User]:
        """Resolves unique owner recipients (guild owner + configured bot owner) for DM delivery."""
        ids = []
        if guild and guild.owner_id:
            ids.append(guild.owner_id)
        if bot_config.owner_id and bot_config.owner_id not in ids:
            ids.append(bot_config.owner_id)

        recipients: List[discord.User] = []
        for uid in ids:
            user = self.bot.get_user(uid)
            if not user and guild:
                user = guild.get_member(uid)
            if not user:
                try:
                    user = await self.bot.fetch_user(uid)
                except Exception:
                    user = None
            if user and not user.bot:
                recipients.append(user)
        return recipients

    async def _dm_owners(self, guild: discord.Guild, embed: discord.Embed) -> int:
        """Sends an audit DM embed to the Server Owner and configured Bot Owner. Returns count sent."""
        sent = 0
        for owner in await self._get_owner_recipients(guild):
            try:
                await owner.send(embed=embed)
                sent += 1
            except discord.Forbidden:
                logger.warning("Cannot DM owner %s (%d): DMs are closed.", owner, owner.id)
            except Exception as e:
                logger.debug("Failed DMing owner %s: %s", owner, e)
        return sent

    async def _find_audit_entry(
        self,
        guild: discord.Guild,
        action: discord.AuditLogAction,
        target_id: int
    ) -> Optional[discord.AuditLogEntry]:
        """Queries recent Discord Audit Logs for the matching target ID."""
        if not guild or not getattr(guild, "me", None) or not guild.me.guild_permissions.view_audit_log:
            return None
        await asyncio.sleep(0.6)
        now_utc = datetime.now(timezone.utc)
        try:
            async for entry in guild.audit_logs(limit=6, action=action):
                if entry.target and getattr(entry.target, "id", None) == target_id:
                    if abs((now_utc - entry.created_at).total_seconds()) <= 15:
                        return entry
        except Exception as e:
            logger.debug("Audit log query failed for %s: %s", action, e)
        return None

    async def _post_mod_log(self, guild: discord.Guild, embed: discord.Embed) -> None:
        """Posts a copy of the compulsory-reason audit embed to the server's mod/security log channel."""
        log_cog = self.bot.get_cog("LoggingSystem")
        if log_cog and hasattr(log_cog, "_get_target_channel"):
            ch = log_cog._get_target_channel(guild, "mod") or log_cog._get_target_channel(guild, "security")
            if ch:
                try:
                    await ch.send(embed=embed)
                except Exception:
                    pass

    @staticmethod
    def is_immune_owner(guild: Optional[discord.Guild], user: Optional[Union[discord.Member, discord.User]]) -> bool:
        """Returns True if the user is the Server Owner, Bot Owner, or Developer (completely immune)."""
        if not user:
            return False
        if bot_config.is_guild_owner(guild, user.id):
            return True
        if bot_config.is_bot_owner(user.id):
            return True
        if security_manager.is_developer(user.id):
            return True
        return False

    async def _handle_mod_activity(
        self,
        guild: discord.Guild,
        action_label: str,
        target_str: str,
        moderator: Optional[Union[discord.Member, discord.User]],
        reason: Optional[str],
        revert_coro=None,
    ) -> None:
        """Core processor: verifies compulsory reason, auto-reverts if missing, DMs mod & Owner."""
        bot_id = self.bot.user.id if self.bot.user else 0
        if moderator and moderator.id == bot_id:
            if reason and (AUTO_REVERT_TAG in reason or MOD_CMD_TAG in reason):
                return

        # Owner / Bot Owner is 100% immune from compulsory reason enforcement, auto-reverts, and DM prompts
        if self.is_immune_owner(guild, moderator):
            return

        now_utc = datetime.now(timezone.utc)
        mod_str = f"{moderator.mention} (`{moderator}` | `{moderator.id}`)" if moderator else "*Unknown Moderator (Audit Log unavailable)*"
        has_admin = bool(isinstance(moderator, discord.Member) and moderator.guild_permissions.administrator)

        if self.is_valid_reason(reason):
            # Valid reason supplied -> DM Owner with full report
            embed = discord.Embed(
                title=f"🛡️ Mod Activity: {action_label}",
                color=discord.Color.blue(),
                timestamp=now_utc
            )
            embed.add_field(name="Server", value=f"{guild.name} (`{guild.id}`)", inline=True)
            embed.add_field(name="Moderator", value=mod_str + (" `[ADMIN]`" if has_admin else ""), inline=True)
            embed.add_field(name="Target", value=target_str, inline=False)
            embed.add_field(name="Compulsory Reason", value=f"```{reason.strip()}```", inline=False)
            embed.set_footer(text="Karuppu Compulsory Mod Reason Guard")
            await self._dm_owners(guild, embed)
            return

        # Missing compulsory reason (even if moderator has Administrator perms!)
        reverted = False
        revert_note = "Action cannot be auto-undone by Discord API; moderator prompted via DM for compulsory reason."
        if revert_coro is not None:
            try:
                await revert_coro()
                reverted = True
                revert_note = "✅ **Auto-Reverted** immediately because no compulsory reason was provided."
            except Exception as rev_err:
                revert_note = f"⚠️ Auto-revert attempted but failed: `{rev_err}`"

        # 1. DM the Owner immediately
        owner_embed = discord.Embed(
            title=f"🚨 Mod Action Without Compulsory Reason: {action_label}",
            color=discord.Color.red(),
            timestamp=now_utc
        )
        owner_embed.add_field(name="Server", value=f"{guild.name} (`{guild.id}`)", inline=True)
        owner_embed.add_field(name="Moderator", value=mod_str + (" `[ADMIN]`" if has_admin else ""), inline=True)
        owner_embed.add_field(name="Target", value=target_str, inline=False)
        owner_embed.add_field(name="Compulsory Reason", value="❌ **NONE PROVIDED**", inline=True)
        owner_embed.add_field(name="Enforcement", value=revert_note, inline=False)
        owner_embed.set_footer(text="Even Administrators must provide a reason • Karuppu Guard")
        await self._dm_owners(guild, owner_embed)
        await self._post_mod_log(guild, owner_embed)

        # 2. Log incident to SQLite
        try:
            await db.log_incident(
                guild_id=guild.id,
                user_id=moderator.id if moderator else 0,
                username=str(moderator) if moderator else "Unknown",
                rule_triggered=f"Missing Compulsory Reason ({action_label})",
                confidence="HIGH",
                raw_evidence=f"Target: {target_str} | Reverted: {reverted}",
                action_taken="Auto-Reverted + Owner DM" if reverted else "Owner DM + Mod DM Prompt"
            )
        except Exception:
            pass

        # 3. DM the Moderator requiring a compulsory reason
        if moderator and not moderator.bot:
            self.pending_dm_reasons[moderator.id] = {
                "guild_id": guild.id,
                "guild_name": guild.name,
                "action": action_label,
                "target": target_str,
                "reverted": reverted,
                "expires_at": time.time() + 120.0,
            }
            mod_embed = discord.Embed(
                title=f"⛔ Compulsory Reason Required — {action_label}",
                color=discord.Color.red(),
                description=(
                    f"In **{guild.name}**, **everyone** (including Administrators) must provide a reason for **{action_label}** (`{target_str}`).\n\n"
                    f"**Status:** {revert_note}\n\n"
                    f"👉 **Please reply to this DM with your reason within 2 minutes** so it can be forwarded to the Server Owner.\n"
                    f"💡 *Tip: Use `/mod` or enter a reason in Discord's audit-log reason box so your actions aren't reverted.*"
                ),
                timestamp=now_utc
            )
            try:
                await moderator.send(embed=mod_embed)
            except Exception:
                pass

    # ==========================================
    # REAL-TIME MOD & CHANNEL AUDIT LISTENERS
    # ==========================================

    @commands.Cog.listener()
    async def on_member_update(self, before: discord.Member, after: discord.Member):
        # Detect newly applied Discord Timeout
        if getattr(before, "timed_out_until", None) != getattr(after, "timed_out_until", None):
            if after.timed_out_until is not None:
                guild = after.guild
                entry = await self._find_audit_entry(guild, discord.AuditLogAction.member_update, after.id)
                moderator = entry.user if entry else None
                reason = entry.reason if entry else None

                async def _revert_timeout():
                    if guild.me.guild_permissions.moderate_members:
                        await after.timeout(None, reason=AUTO_REVERT_TAG)
                    else:
                        raise RuntimeError("Missing Moderate Members permission")

                await self._handle_mod_activity(
                    guild=guild,
                    action_label="Member Timeout",
                    target_str=f"{after.mention} (`{after}` | `{after.id}`)",
                    moderator=moderator,
                    reason=reason,
                    revert_coro=_revert_timeout,
                )

    @commands.Cog.listener()
    async def on_member_remove(self, member: discord.Member):
        guild = member.guild
        entry = await self._find_audit_entry(guild, discord.AuditLogAction.kick, member.id)
        if not entry:
            return
        await self._handle_mod_activity(
            guild=guild,
            action_label="Member Kick",
            target_str=f"{member.mention} (`{member}` | `{member.id}`)",
            moderator=entry.user,
            reason=entry.reason,
            revert_coro=None,
        )

    @commands.Cog.listener()
    async def on_member_ban(self, guild: discord.Guild, user: Union[discord.User, discord.Member]):
        entry = await self._find_audit_entry(guild, discord.AuditLogAction.ban, user.id)
        moderator = entry.user if entry else None
        reason = entry.reason if entry else None

        async def _revert_ban():
            if guild.me.guild_permissions.ban_members:
                await guild.unban(user, reason=AUTO_REVERT_TAG)
            else:
                raise RuntimeError("Missing Ban Members permission")

        await self._handle_mod_activity(
            guild=guild,
            action_label="Member Ban",
            target_str=f"{user.mention} (`{user}` | `{user.id}`)",
            moderator=moderator,
            reason=reason,
            revert_coro=_revert_ban,
        )

    @commands.Cog.listener()
    async def on_guild_channel_create(self, channel: discord.abc.GuildChannel):
        guild = channel.guild
        entry = await self._find_audit_entry(guild, discord.AuditLogAction.channel_create, channel.id)
        moderator = entry.user if entry else None
        reason = entry.reason if entry else None

        async def _revert_channel_create():
            if guild.me.guild_permissions.manage_channels:
                await channel.delete(reason=AUTO_REVERT_TAG)
            else:
                raise RuntimeError("Missing Manage Channels permission")

        await self._handle_mod_activity(
            guild=guild,
            action_label="Channel Created",
            target_str=f"#{channel.name} (`{channel.id}`)",
            moderator=moderator,
            reason=reason,
            revert_coro=_revert_channel_create,
        )

    @commands.Cog.listener()
    async def on_guild_channel_delete(self, channel: discord.abc.GuildChannel):
        guild = channel.guild
        entry = await self._find_audit_entry(guild, discord.AuditLogAction.channel_delete, channel.id)
        moderator = entry.user if entry else None
        reason = entry.reason if entry else None

        await self._handle_mod_activity(
            guild=guild,
            action_label="Channel Deleted",
            target_str=f"#{channel.name} (`{channel.id}`)",
            moderator=moderator,
            reason=reason,
            revert_coro=None,
        )

    @commands.Cog.listener()
    async def on_message(self, message: discord.Message):
        """Captures compulsory-reason DM replies from moderators and forwards them to the Owner."""
        if message.author.bot or message.guild is not None:
            return
        pending = self.pending_dm_reasons.get(message.author.id)
        if not pending:
            return
        if time.time() > pending["expires_at"]:
            self.pending_dm_reasons.pop(message.author.id, None)
            return

        supplied = message.content.strip()
        if not self.is_valid_reason(supplied):
            await message.reply("❌ Please provide a valid reason (at least 3 characters).")
            return

        self.pending_dm_reasons.pop(message.author.id, None)
        guild = self.bot.get_guild(pending["guild_id"])

        follow_embed = discord.Embed(
            title=f"📩 Moderator Reason Submitted: {pending['action']}",
            color=discord.Color.gold(),
            timestamp=datetime.now(timezone.utc)
        )
        follow_embed.add_field(name="Server", value=f"{pending['guild_name']} (`{pending['guild_id']}`)", inline=True)
        follow_embed.add_field(name="Moderator", value=f"{message.author.mention} (`{message.author}` | `{message.author.id}`)", inline=True)
        follow_embed.add_field(name="Target", value=pending["target"], inline=False)
        follow_embed.add_field(name="Submitted Reason", value=f"```{supplied}```", inline=False)
        follow_embed.set_footer(text="Forwarded from Moderator DM • Karuppu Guard")

        if guild:
            await self._dm_owners(guild, follow_embed)
            await self._post_mod_log(guild, follow_embed)

        await message.reply("✅ Thank you. Your reason has been recorded and sent to the Server Owner.")

    # ==========================================
    # /mod SLASH COMMAND (COMPULSORY REASON)
    # ==========================================

    @app_commands.command(
        name="mod",
        description="[Mod/Admin/Trusted] Execute timeout, kick, ban, or channel action with compulsory reason."
    )
    @app_commands.describe(
        action="Moderation or channel action to perform",
        reason="COMPULSORY reason (sent directly to Owner DM)",
        member="Target member (required for timeout, kick, ban)",
        channel="Target channel (required for delete_channel)",
        channel_name="New channel name (required for create_text / create_voice)",
        duration_minutes="Timeout duration in minutes (default: 10, max: 40320)"
    )
    @app_commands.choices(action=[
        app_commands.Choice(name="Timeout Member", value="timeout"),
        app_commands.Choice(name="Kick Member", value="kick"),
        app_commands.Choice(name="Ban Member", value="ban"),
        app_commands.Choice(name="Create Text Channel", value="create_text"),
        app_commands.Choice(name="Create Voice Channel", value="create_voice"),
        app_commands.Choice(name="Delete Channel", value="delete_channel"),
    ])
    async def slash_mod(
        self,
        interaction: discord.Interaction,
        action: app_commands.Choice[str],
        reason: Optional[str] = None,
        member: Optional[discord.Member] = None,
        channel: Optional[discord.abc.GuildChannel] = None,
        channel_name: Optional[str] = None,
        duration_minutes: Optional[int] = 10,
    ):
        await interaction.response.defer(ephemeral=True)
        guild = interaction.guild
        if not guild:
            await interaction.followup.send("❌ This command can only be used inside a server.", ephemeral=True)
            return

        if not bot_config.is_trusted_or_mod(guild, interaction.user):
            await interaction.followup.send("❌ Moderator, Administrator, or Trusted Member permissions required.", ephemeral=True)
            return

        is_immune = self.is_immune_owner(guild, interaction.user)
        if not is_immune and not self.is_valid_reason(reason):
            await interaction.followup.send("❌ A valid compulsory reason (at least 3 characters) is required for everyone, including Administrators.", ephemeral=True)
            return

        effective_reason = reason.strip() if (reason and reason.strip()) else "Executed by Owner (Immune)"
        act = action.value
        audit_reason = f"{MOD_CMD_TAG} by {interaction.user}] {effective_reason}"
        target_str = ""
        action_label = action.name

        try:
            if act in ("timeout", "kick", "ban"):
                if not member:
                    await interaction.followup.send(f"❌ Please select a `member` for `{action.name}`.", ephemeral=True)
                    return
                if member.id == guild.owner_id:
                    await interaction.followup.send("❌ Cannot moderate the Server Owner.", ephemeral=True)
                    return
                if member.top_role >= guild.me.top_role:
                    await interaction.followup.send(f"❌ Bot's highest role must be above {member.mention}'s highest role.", ephemeral=True)
                    return

                target_str = f"{member.mention} (`{member}` | `{member.id}`)"
                if act == "timeout":
                    from datetime import timedelta
                    mins = max(1, min(int(duration_minutes or 10), 40320))
                    await member.timeout(timedelta(minutes=mins), reason=audit_reason)
                    action_label = f"Member Timeout ({mins}m)"
                elif act == "kick":
                    await member.kick(reason=audit_reason)
                    action_label = "Member Kick"
                elif act == "ban":
                    await member.ban(reason=audit_reason, delete_message_days=0)
                    action_label = "Member Ban"

            elif act == "create_text":
                if not channel_name or not channel_name.strip():
                    await interaction.followup.send("❌ Please provide `channel_name` to create a text channel.", ephemeral=True)
                    return
                ch = await guild.create_text_channel(name=channel_name.strip(), reason=audit_reason)
                target_str = f"{ch.mention} (`{ch.id}`)"
                action_label = "Channel Created (Text)"

            elif act == "create_voice":
                if not channel_name or not channel_name.strip():
                    await interaction.followup.send("❌ Please provide `channel_name` to create a voice channel.", ephemeral=True)
                    return
                ch = await guild.create_voice_channel(name=channel_name.strip(), reason=audit_reason)
                target_str = f"🔊 {ch.name} (`{ch.id}`)"
                action_label = "Channel Created (Voice)"

            elif act == "delete_channel":
                if not channel:
                    await interaction.followup.send("❌ Please select a `channel` to delete.", ephemeral=True)
                    return
                target_str = f"#{channel.name} (`{channel.id}`)"
                await channel.delete(reason=audit_reason)
                action_label = "Channel Deleted"

        except discord.Forbidden:
            await interaction.followup.send("❌ Bot lacks the required Discord permissions to execute this action.", ephemeral=True)
            return
        except Exception as e:
            await interaction.followup.send(f"❌ Failed executing `{action.name}`: `{e}`", ephemeral=True)
            return

        # Notify Owner via DM + Mod Log
        dm_embed = discord.Embed(
            title=f"🛡️ Mod Activity: {action_label}",
            color=discord.Color.blue(),
            timestamp=datetime.now(timezone.utc)
        )
        dm_embed.add_field(name="Server", value=f"{guild.name} (`{guild.id}`)", inline=True)
        dm_embed.add_field(name="Moderator", value=f"{interaction.user.mention} (`{interaction.user}` | `{interaction.user.id}`)", inline=True)
        dm_embed.add_field(name="Target", value=target_str, inline=False)
        dm_embed.add_field(name="Compulsory Reason", value=f"```{effective_reason}```", inline=False)
        dm_embed.set_footer(text="Executed via /mod • Sent to Owner DM")

        if not is_immune:
            await self._dm_owners(guild, dm_embed)
        await self._post_mod_log(guild, dm_embed)

        await interaction.followup.send(
            f"✅ **{action_label}** executed on {target_str}.\n📝 **Reason logged:** `{effective_reason}`",
            ephemeral=True
        )


async def setup(bot: commands.Bot):
    await bot.add_cog(CompulsoryModReason(bot))
