"""Interactive, beginner-friendly /help command cog.
Provides clear, human-understandable documentation and setup guides for public server owners.
"""
import discord
from discord import app_commands
from discord.ext import commands

HELP_PAGES = {
    "quickstart": {
        "title": "🚀 3-Step Setup Guide (Quickstart)",
        "color": discord.Color.blue(),
        "description": (
            "Welcome to **Antigravity Security**! In just 1 click, your server will be fully protected from join raids, scam links, and mic spam.\n\n"
            "### ⚡ Recommended: 1-Click Auto Setup\n"
            "Just type this single command:\n"
            "`/security auto_setup [allowed_role]`\n"
            "The bot will automatically create a private category **`＝＝＝𓆩『  𝗕𝗘𝗛𝗜𝗡𝗗 𝗧𝗛𝗘 𝗦𝗖𝗘𝗡𝗘𝗦  』𓆪＝＝＝`**, set up the **`🚨・𝗰𝗼𝗺𝗺𝗮𝗻𝗱-𝗰𝗲𝗻𝘁𝗲𝗿`** and all 5 log channels, and lock them so they are only visible to admins & allowed staff!\n\n"
            "### Step 2: Connect Your Level Roles\n"
            "Select which level roles unlock links, GIFs, and archives:\n"
            "• `/security set_role gate:links role:@YourLevelRole` *(e.g. Level 5)*\n"
            "• `/security set_role gate:media role:@YourLevelRole` *(e.g. Level 5)*\n"
            "• `/security set_role gate:archives role:@YourLevelRole` *(e.g. Level 10)*\n\n"
            "### Step 3: Turn On Active Protection\n"
            "The bot starts in **Dry-Run Mode** (it alerts mods without punishing members so you can test).\n"
            "When you're ready for automatic protection, type:\n"
            "`/security toggle_dry_run`\n\n"
            "✅ *That's it! Your server is now guarded 24/7.*"
        )
    },
    "level_gates": {
        "title": "🔒 Progressive Trust (Level Role Gates)",
        "color": discord.Color.gold(),
        "description": (
            "### How Does This Stop 99% of Scammers?\n"
            "Scam bots and compromised accounts usually join a server and immediately post fake Nitro, Steam gift, or crypto links in chat.\n\n"
            "**Progressive Trust** solves this by gently locking high-risk perks behind earned level roles:\n"
            "• **Links & URLs**: New members cannot share external links until reaching your configured role.\n"
            "• **GIFs & Media**: Prevents unranked spam bots from flooding chat with memes or Tenor GIFs.\n"
            "• **ZIP / RAR Files**: Stops unknown accounts from distributing token-loggers.\n"
            "• **Discord Server Invites**: Stops rival servers from poaching your members.\n\n"
            "### 💡 Friendly Member Experience\n"
            "When a new member tries to post a link, the bot removes it and leaves a polite note:\n"
            "> *\"🔒 Links unlock at @LevelRole! Keep chatting to level up!\"*\n"
            "This note **auto-deletes after 6 seconds**, keeping your chat completely clean and drama-free.\n\n"
            "### 👑 Smart Level Inheritance\n"
            "Even if your leveling bot removes earlier roles when someone levels up to higher ranks (e.g. Level 50), the bot knows they are higher level and never removes their permissions."
        )
    },
    "voice_protection": {
        "title": "🔊 Voice Channel & Anti-Hopping Defense",
        "color": discord.Color.purple(),
        "description": (
            "Voice channel raids are one of the most disruptive attacks on Discord. Here is how the bot defends your VCs:\n\n"
            "### Anti-VC Hopping (Connect Sound Spam)\n"
            "• Attackers often rapidly join and leave voice channels to blast everyone's headphones with Discord join/disconnect chimes.\n"
            "• The bot detects rapid channel switching (> 5 switches in 10s), disconnects the user from voice, and applies a 5-minute timeout.\n"
            "• Mod alert cards are dispatched to your log channel with quick Disconnect / Timeout action buttons."
        )
    },
    "raid_scam": {
        "title": "🛡️ Raid, Scam & Malware Defenses",
        "color": discord.Color.red(),
        "description": (
            "The bot continuously monitors events in real-time to stop coordinated attacks:\n\n"
            "• 🚨 **Anti-Raid Join Tracker**: Flags sudden bursts of accounts joining in seconds, especially accounts created less than 24 hours ago.\n"
            "• 🛡️ **Anti-Nuke Shield**: Stops rogue admins or compromised bots from mass deleting channels, mass deleting roles, or mass banning members.\n"
            "• 💬 **Anti-Spam (10 Message Ceiling)**: No message can be sent more than 10 times. Stops burst flooding, identical copypasta, and mass pings.\n"
            "• 🛑 **Phishing & Brand Spoof Scanner**: Catches typosquatting like `discorcl-gift.com` or Cyrillic lookalikes mimicking Steam/Nitro.\n"
            "• ☣️ **Executable Blocker**: Instantly deletes `.exe`, `.scr`, `.bat`, `.apk`, and double-extension files (`photo.png.exe`).\n"
            "• 🤖 **Compromised Account Shield**: If a real friend's account gets hacked and starts sending *\"test my new game\"* token stealers, the bot quarantines the account for 1 hour to prevent damage.\n"
            "• 🏷️ **Zalgo / Screen-Lag Sanitizer**: Cleans invisible names or vertical screen-crashing text.\n"
            "• 🔒 **Member Quarantine & Role Backup**: Use `/quarantine @member [reason]` (or `!quarantine`) to strip all roles, block channel/voice visibility, and isolate an account indefinitely. When an Admin/Owner runs `/unquarantine @user`, all their backed-up roles are automatically restored!\n"
            "• 🪓 **One-Click Raid Purge**: Use `/security purge_raid` to kick or ban a 50-bot raid wave in one click."
        )
    },
    "owner_controls": {
        "title": "👑 Server Owner Controls & Authority",
        "color": discord.Color.dark_gold(),
        "description": (
            "### The Server Owner Has Sole Authority\n"
            "To prevent rogue moderators or compromised bots from disabling security, **only the Server Owner** has exclusive control over critical administrative functions.\n\n"
            "### Owner-Exclusive Commands:\n"
            "• `/panel` — Master interactive Command Hub for security, quarantine, voice, and logs.\n"
            "• `/trusted add user:@User` — [Owner/Admin] Designate a trusted member (full security bypass & command access without Discord perms).\n"
            "• `/trusted remove user:@User` — [Owner/Admin] Revoke a member's trusted status.\n"
            "• `/trusted list` — View all trusted members in this server.\n"
            "• `/pfp set [image] [image_url]` — [Owner/Admin/Trusted] Change the bot's profile picture (logo) only for this server.\n"
            "• `/pfp reset` — [Owner/Admin/Trusted] Reset the bot's server logo back to the global default.\n"
            "• `/security set_unmute_role <role>` — Select which role is authorized to reverse server mutes.\n"
            "• `/security lockdown` — Emergency lockdown of server channels.\n"
            "• `/logsync` — Binds existing server log channels without creating new ones."
        )
    },
    "logging": {
        "title": "📑 Dedicated Audit & Activity Logs",
        "color": discord.Color.teal(),
        "description": (
            "Never wonder what happened on your server again. Every event is organized into separate, dedicated channels in your **`＝＝＝𓆩『  𝗕𝗘𝗛𝗜𝗡𝗗 𝗧𝗛𝗘 𝗦𝗖𝗘𝗡𝗘𝗦  』𓆪＝＝＝`** suite:\n\n"
            "### 🚨 1. Command Center (`#🚨・𝗰𝗼𝗺𝗺𝗮𝗻𝗱-𝗰𝗲𝗻𝘁𝗲𝗿`)\n"
            "• Live raid alerts, phishing scam catches, and 1-click mod action cards.\n\n"
            "### 💬 2. Chat Logs (`#💬・𝗰𝗵𝗮𝘁-𝗹𝗼𝗴𝘀`)\n"
            "• **Message Deletions**: Shows author, channel, deleted text, and attachment filenames.\n"
            "• **Message Edits**: Shows Before vs After content with a direct jump link.\n\n"
            "### 🔊 3. Voice Mod Logs (`#🔊・𝘃𝗼𝗶𝗰𝗲-𝗹𝗼𝗴𝘀`)\n"
            "• Records staff voice moderation: **who moved who**, **who server-muted/deafened who**, and **who disconnected who**.\n"
            "• Voice channel join/leave/switch routing and voice raid surges.\n\n"
            "### 🎙️ 4. VC State Logs (`#🎙️・𝘃𝗰-𝘀𝘁𝗮𝘁𝗲-𝗹𝗼𝗴𝘀`)\n"
            "• Granular member voice activities:\n"
            "  - **Self-Mute**: Member muted or unmuted their own microphone.\n"
            "  - **Self-Deafen**: Member deafened or undeafened themselves.\n"
            "  - **Camera (Video)**: Member turned webcam/video on or off.\n"
            "  - **Screenshare**: Member started or stopped screensharing/streaming.\n"
            "  - **Soundboard**: Member played soundboard sounds with audio name and volume!\n\n"
            "### 👥 5. Member Logs (`#👥・𝗺𝗲𝗺𝗯𝗲𝗿-𝗹𝗼𝗴𝘀`)\n"
            "• **Joins**: Shows exact account creation date and flags **⚠️ New Accounts (< 24h)**.\n"
            "• **Leaves**: Shows how long they were in the server and the roles they held.\n\n"
            "### 🔨 6. Mod Logs (`#🔨・𝗺𝗼𝗱-𝗹𝗼𝗴𝘀`)\n"
            "• Shows **who did what to whom** and the **exact reason**:\n"
            "  - Bans & Unbans (`@Mod banned @User`)\n"
            "  - Kicks (`@Mod kicked @User`)\n"
            "  - Timeouts (`@Mod timed out @User for 10m`)\n\n"
            "### 📁 7. Server Logs (`#📁・𝘀𝗲𝗿𝘃𝗲𝗿-𝗹𝗼𝗴𝘀`)\n"
            "• Channel and Role creations, deletions, and permission modifications.\n\n"
            "### ⚡ 1-Click Setup Suites\n"
            "• `/logs [allowed_role]` or `!logs` — **Ultimate 32-Channel Logging Suite**! Auto-creates/updates private category `📁 Server Logs` with dedicated channels styled as `log-<name>` (`log-messages`, `log-moderation`, `log-bans`, `log-voice`, `log-vc-status`, etc.). Renames existing channels in-place without duplicating!\n"
            "• `/security auto_setup` — Standard 7-channel security suite (`alerts` + `chat`, `voice`, `vc_state`, `member`, `mod`, `server`)."
        )
    },
    "commands": {
        "title": "📜 Complete Slash Command Reference",
        "color": discord.Color.teal(),
        "description": (
            "### ⚡ Ultra-Fast Short Commands (Top-Level)\n"
            "• `/logs [role]` or `!logs` — 1-Click 32-channel suite with `log-` prefix!\n"
            "• `/vcban <member> [reason] [hours]` — Ban member from voice.\n"
            "• `/vcunban <user> [reason]` — Unban member from voice.\n"
            "• `/vckick <member> [reason]` — Disconnect member from voice.\n"
            "• `/vctimeout <member> <mins> [reason]` — Timeout member from voice.\n"
            "• `/vcuntimeout <member> [reason]` — Lift voice timeout.\n"
            "• `/vcbans` — View active voice bans and timeouts.\n"
            "• `/lock [mins] [reason]` — Emergency server lockdown.\n"
            "• `/unlock` — Lift active server lockdown.\n"
            "• `/purge [mins] [action]` — 1-click raid account purge.\n"
            "• `/setlog <category> <channel>` — Assign channel for log type.\n"
            "• `/setalert <channel>` — Set channel for mod & raid alerts.\n"
            "• `/dryrun` — Toggle testing mode vs active enforcement.\n"
            "• `/status` — View active rules, level gates and bot health.\n\n"
            "### Setup & Configuration\n"
            "• `/security set_role <gate> <role>` — Connect a level role to a security gate (`links`, `media`, `mic`, `archives`, `invites`).\n"
            "• `/security setup` — View current security configuration, level roles, and log channels.\n"
            "• `/security auto_setup` — 1-Click 7-channel staff suite.\n\n"
            "### 24/7 Voice Guard (Stay in Channel)\n"
            "• `/security vc_guard join [channel]` — Connect bot into a voice channel to stay and guard 24/7.\n"
            "• `/security vc_guard leave` — Disconnect the bot from the voice channel.\n"
            "• `/security vc_guard status` — View active Voice Guard channel and connection status.\n\n"
            "### Owner-Only & Trusted Controls\n"
            "• `/trusted add / remove / list` — Designate members who bypass security and can run commands without Discord perms.\n"
            "• `/pfp set / reset` — Customize or reset the bot's profile picture (logo) for this specific server.\n"
            "• `/security set_unmute_role <role>` — [Owner Only] Select which role is authorized to reverse server mutes.\n"
            "• `/security lockdown` — [Owner Only] Emergency lock for all channels."
        )
    }
}

class HelpSelect(discord.ui.Select):
    def __init__(self):
        options = [
            discord.SelectOption(
                label="3-Step Setup Guide",
                value="quickstart",
                description="Get your server protected in under 2 minutes",
                emoji="🚀",
                default=True
            ),
            discord.SelectOption(
                label="Level Gates & Rewards",
                value="level_gates",
                description="How link, media, and file permissions work",
                emoji="🔒"
            ),
            discord.SelectOption(
                label="Voice Channel & Mic Security",
                value="voice_protection",
                description="Stop ear-rape, mic screamers, and chime spam",
                emoji="🎙️"
            ),
            discord.SelectOption(
                label="Raid, Scam & Malware Defenses",
                value="raid_scam",
                description="Phishing, token stealers, and join raid shields",
                emoji="🛡️"
            ),
            discord.SelectOption(
                label="Server Owner Controls",
                value="owner_controls",
                description="How the owner keeps exclusive administrative authority",
                emoji="👑"
            ),
            discord.SelectOption(
                label="Dedicated Audit & Activity Logs",
                value="logging",
                description="Chat, voice, join/leave, and mod logs (who did what)",
                emoji="📑"
            ),
            discord.SelectOption(
                label="Complete Command List",
                value="commands",
                description="Full list of all slash commands and options",
                emoji="📜"
            ),
        ]
        super().__init__(placeholder="Select a topic to explore...", min_values=1, max_values=1, options=options)

    async def callback(self, interaction: discord.Interaction):
        selected_key = self.values[0]
        page = HELP_PAGES.get(selected_key, HELP_PAGES["quickstart"])

        # Update default selected state
        for opt in self.options:
            opt.default = (opt.value == selected_key)

        embed = discord.Embed(
            title=page["title"],
            description=page["description"],
            color=page["color"]
        )
        embed.set_footer(text="Antigravity Security Suite • Use dropdown below to navigate")
        await interaction.response.edit_message(embed=embed, view=self.view)


class HelpView(discord.ui.View):
    def __init__(self):
        super().__init__(timeout=300)
        self.add_item(HelpSelect())


class SecurityHelp(commands.Cog):
    def __init__(self, bot: commands.Bot):
        self.bot = bot

    @app_commands.command(name="help", description="Learn how to configure and use Antigravity Security Bot.")
    async def cmd_help(self, interaction: discord.Interaction):
        page = HELP_PAGES["quickstart"]
        embed = discord.Embed(
            title=page["title"],
            description=page["description"],
            color=page["color"]
        )
        embed.set_footer(text="Antigravity Security Suite • Use dropdown below to navigate")
        view = HelpView()
        await interaction.response.send_message(embed=embed, view=view, ephemeral=True)

async def setup(bot: commands.Bot):
    await bot.add_cog(SecurityHelp(bot))
