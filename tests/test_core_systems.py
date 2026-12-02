"""Unit tests for Core Subsystems: Logging, Auto-Maintenance, Security, i18n, Cooldown, and Database Migrations."""
import unittest
import time
import json
import logging
from src.core.logger import scrub_sensitive_data, RingBufferLogHandler, AutoMaintenanceMonitor
from src.core.security import RateLimiter, SecurityManager
from src.core.i18n import I18nManager
from src.core.cooldown import CooldownManager

class TestCoreLoggingAndMaintenance(unittest.TestCase):
    def test_sensitive_data_scrubber(self):
        part1 = "MTA1OTI4MzYxMjM0NTY3ODkwMQ"
        part2 = "GabcDE"
        part3 = "1234567890abcdefghijklmnopqrstuv"
        fake_token = f"{part1}.{part2}.{part3}"
        raw_msg = f"Failed to connect using token={fake_token} and password: 'SuperSecretPassword123!'"
        scrubbed = scrub_sensitive_data(raw_msg)
        self.assertNotIn(fake_token, scrubbed)
        self.assertNotIn("SuperSecretPassword123!", scrubbed)
        self.assertIn("REDACTED", scrubbed)

    def test_ring_buffer_log_handler(self):
        handler = RingBufferLogHandler(capacity=10)
        logger = logging.getLogger("test_ring_buffer")
        logger.addHandler(handler)
        logger.setLevel(logging.DEBUG)

        for i in range(15):
            logger.info("Test message %d", i)

        logs = handler.get_logs(limit=20)
        self.assertLessEqual(len(logs), 10)
        self.assertEqual(logs[0]["level"], "INFO")

    def test_auto_maintenance_monitor_trip(self):
        monitor = AutoMaintenanceMonitor(threshold=3, window_seconds=10)
        self.assertFalse(monitor.is_tripped)

        # Record 2 errors -> not tripped
        monitor.record_error({"level": "ERROR", "message": "Err 1"})
        monitor.record_error({"level": "ERROR", "message": "Err 2"})
        self.assertFalse(monitor.is_tripped)

        # Record 3rd error -> trips maintenance
        monitor.record_error({"level": "ERROR", "message": "Err 3"})
        self.assertTrue(monitor.is_tripped)
        self.assertIsNotNone(monitor.trip_reason)

        # Reset
        monitor.reset_maintenance("TestRunner")
        self.assertFalse(monitor.is_tripped)

class TestSecurityAndRateLimiting(unittest.TestCase):
    def test_rate_limiter_sliding_window(self):
        limiter = RateLimiter(max_requests=3, window_seconds=2)
        key = "client_test_1"

        allowed1, _ = limiter.is_allowed(key)
        allowed2, _ = limiter.is_allowed(key)
        allowed3, _ = limiter.is_allowed(key)
        allowed4, retry_after = limiter.is_allowed(key)

        self.assertTrue(allowed1)
        self.assertTrue(allowed2)
        self.assertTrue(allowed3)
        self.assertFalse(allowed4)
        self.assertGreaterEqual(retry_after, 1)

    def test_csrf_token_lifecycle(self):
        sec = SecurityManager()
        session_id = "user_12345"
        token = sec.generate_csrf_token(session_id)

        self.assertTrue(sec.validate_csrf_token(session_id, token))
        self.assertFalse(sec.validate_csrf_token("different_user", token))
        self.assertFalse(sec.validate_csrf_token(session_id, "invalid:token:format"))

    def test_developer_authorization(self):
        sec = SecurityManager()
        sec._dev_ids = {999888777}
        self.assertTrue(sec.is_developer(999888777))
        self.assertTrue(sec.is_developer("999888777"))
        self.assertFalse(sec.is_developer(111222333))

class TestI18nAndCooldown(unittest.TestCase):
    def test_i18n_translation_and_fallback(self):
        mgr = I18nManager(default_locale="en")
        en_str = mgr.get("blacklisted_user", locale="en")
        self.assertIn("blacklisted", en_str)

        es_str = mgr.get("blacklisted_user", locale="es")
        self.assertIn("bloqueado", es_str)

        # Fallback to key or English if key not found in target
        fallback_str = mgr.get("unknown_key_xyz", locale="es")
        self.assertEqual(fallback_str, "unknown_key_xyz")

    def test_cooldown_manager(self):
        cd = CooldownManager(default_cooldown_seconds=1.0)
        guild_id = 100
        user_id = 200
        cmd = "quarantine"

        is_cd1, rem1 = cd.check_cooldown(guild_id, user_id, cmd)
        self.assertFalse(is_cd1)
        self.assertEqual(rem1, 0.0)

        # Immediate next invocation should be on cooldown
        is_cd2, rem2 = cd.check_cooldown(guild_id, user_id, cmd)
        self.assertTrue(is_cd2)
        self.assertGreater(rem2, 0.0)

        # Reset
        cd.reset_cooldown(guild_id, user_id, cmd)
        is_cd3, _ = cd.check_cooldown(guild_id, user_id, cmd)
        self.assertFalse(is_cd3)

    def test_trusted_member_bypass_and_permission(self):
        from unittest.mock import MagicMock
        from src.config import bot_config
        guild = MagicMock()
        guild.id = 777777777
        guild.owner_id = 111111111

        member = MagicMock()
        member.id = 555555555
        member.bot = False
        member.roles = []
        member.guild_permissions = MagicMock()
        member.guild_permissions.administrator = False
        member.guild_permissions.manage_guild = False
        member.guild_permissions.moderate_members = False

        # Initially not trusted, not bypassed, not mod
        bot_config.trusted_members_cache.discard((guild.id, member.id))
        self.assertFalse(bot_config.is_trusted(guild.id, member.id))
        self.assertFalse(bot_config.is_bypassed(guild, member))
        self.assertFalse(bot_config.is_trusted_or_mod(guild, member))

        # Add to trusted members
        bot_config.add_trusted_cache(guild.id, member.id)
        self.assertTrue(bot_config.is_trusted(guild.id, member.id))
        self.assertTrue(bot_config.is_bypassed(guild, member))
        self.assertTrue(bot_config.is_trusted_or_mod(guild, member))

        # Clean up
        bot_config.remove_trusted_cache(guild.id, member.id)
        self.assertFalse(bot_config.is_trusted(guild.id, member.id))
        self.assertFalse(bot_config.is_bypassed(guild, member))
        self.assertFalse(bot_config.is_trusted_or_mod(guild, member))

class TestServerBotPfp(unittest.IsolatedAsyncioTestCase):
    async def test_pfp_set_and_reset(self):
        from unittest.mock import AsyncMock, MagicMock, patch
        import discord
        from src.cogs.admin import SecurityAdmin

        bot = MagicMock()
        cog = SecurityAdmin(bot)

        guild = MagicMock(spec=discord.Guild)
        guild.id = 987654321
        guild.name = "Test Server"
        guild.owner_id = 111111111
        guild.me = MagicMock()
        guild.me.edit = AsyncMock()
        guild.me.display_avatar = MagicMock()
        guild.me.display_avatar.url = "https://cdn.discordapp.com/avatars/1/2.png"

        owner = MagicMock(spec=discord.Member)
        owner.id = 111111111

        interaction = MagicMock(spec=discord.Interaction)
        interaction.guild = guild
        interaction.guild_id = guild.id
        interaction.user = owner
        interaction.response = MagicMock()
        interaction.response.send_message = AsyncMock()
        interaction.response.defer = AsyncMock()
        interaction.followup = MagicMock()
        interaction.followup.send = AsyncMock()

        attachment = MagicMock(spec=discord.Attachment)
        attachment.content_type = "image/png"
        attachment.size = 1024
        attachment.read = AsyncMock(return_value=b"\x89PNG\r\n\x1a\nfakebytes")

        with patch("src.cogs.admin.db.log_admin_action", new=AsyncMock()) as mock_log:
            await cog.pfp_set.callback(cog, interaction, image=attachment, image_url=None)
            guild.me.edit.assert_awaited_once()
            _, kwargs = guild.me.edit.call_args
            self.assertEqual(kwargs["avatar"], b"\x89PNG\r\n\x1a\nfakebytes")
            mock_log.assert_awaited_once()
            # Verify the kwargs passed to log_admin_action actually bind to the real method signature
            import inspect
            from src.database import db as real_db
            sig = inspect.signature(real_db.log_admin_action)
            sig.bind(*mock_log.call_args.args, **mock_log.call_args.kwargs)

            guild.me.edit.reset_mock()
            mock_log.reset_mock()
            await cog.pfp_reset.callback(cog, interaction)
            guild.me.edit.assert_awaited_once()
            _, kwargs_reset = guild.me.edit.call_args
            self.assertIsNone(kwargs_reset["avatar"])
            sig.bind(*mock_log.call_args.args, **mock_log.call_args.kwargs)

    async def test_pfp_set_denies_regular_member(self):
        from unittest.mock import AsyncMock, MagicMock
        import discord
        from src.cogs.admin import SecurityAdmin

        cog = SecurityAdmin(MagicMock())
        guild = MagicMock(spec=discord.Guild)
        guild.id = 987654321
        guild.owner_id = 111111111

        regular = MagicMock(spec=discord.Member)
        regular.id = 222222222
        regular.guild_permissions = discord.Permissions.none()

        interaction = MagicMock(spec=discord.Interaction)
        interaction.guild = guild
        interaction.user = regular
        interaction.response = MagicMock()
        interaction.response.send_message = AsyncMock()

        await cog.pfp_set.callback(cog, interaction, image=None, image_url="https://example.com/a.png")
        interaction.response.send_message.assert_awaited_once()
        args, _ = interaction.response.send_message.call_args
        self.assertIn("Access Denied", args[0])


class TestAutofixDiagnosis(unittest.IsolatedAsyncioTestCase):
    async def test_run_autofix_repairs_logs_dedups_and_verifies_commands(self):
        from unittest.mock import AsyncMock, MagicMock, patch
        import discord
        from discord import app_commands
        from src.cogs.admin import SecurityAdmin, ShortCommands
        from src.config import bot_config

        bot = MagicMock()
        bot.extensions = {
            "src.cogs.trust_gate": object(), "src.cogs.voice_protection": object(),
            "src.cogs.raid_detector": object(), "src.cogs.spam_detector": object(),
            "src.cogs.anti_nuke": object(), "src.cogs.link_filter": object(),
            "src.cogs.attachment_scanner": object(), "src.cogs.invite_filter": object(),
            "src.cogs.account_anomaly": object(), "src.cogs.name_sanitizer": object(),
            "src.cogs.webhook_guard": object(), "src.cogs.lockdown": object(),
            "src.cogs.quarantine": object(), "src.cogs.admin": object(),
            "src.cogs.control_center": object(), "src.cogs.help": object(),
            "src.cogs.logging_system": object(),
        }
        bot.extension_errors = {}
        log_cog = MagicMock()
        log_cog._get_target_channel = MagicMock()
        bot.get_cog.side_effect = lambda name: log_cog if name == "LoggingSystem" else None
        bot.cogs = {"LoggingSystem": log_cog}

        async def _dummy_cb(interaction):
            pass

        cmd_ok = MagicMock(spec=app_commands.Command)
        cmd_ok.name = "autofix"
        cmd_ok.callback = _dummy_cb
        cmd_ok.binding = None

        cmd_stale = MagicMock(spec=app_commands.Command)
        cmd_stale.name = "old_duplicate"

        bot.tree = MagicMock()
        bot.tree.get_commands.side_effect = lambda guild=None: [cmd_ok, cmd_stale, cmd_stale] if guild else [cmd_ok]
        bot.tree.clear_commands = MagicMock()
        bot.tree.copy_global_to = MagicMock()
        bot.tree.sync = AsyncMock(return_value=[cmd_ok])

        admin_cog = SecurityAdmin(bot)
        short_cog = ShortCommands(bot, admin_cog)

        guild = MagicMock(spec=discord.Guild)
        guild.id = 555666777
        guild.name = "DiagServer"
        guild.owner_id = 111111111
        guild.me = MagicMock()
        guild.me.guild_permissions = discord.Permissions.all()
        guild.get_role = MagicMock(return_value=None)

        # Log channel with missing send_messages permission -> should be repaired
        bad_log_ch = MagicMock(spec=discord.TextChannel)
        bad_log_ch.id = 444444
        bad_log_ch.mention = "#log-security"
        bad_log_ch.permissions_for = MagicMock(return_value=discord.Permissions(view_channel=True, send_messages=False))
        bad_log_ch.set_permissions = AsyncMock()
        guild.get_channel.side_effect = lambda cid: bad_log_ch if cid == 444444 else None

        actor = MagicMock(spec=discord.Member)
        actor.id = 111111111

        admin_cog.sync_existing_log_channels = AsyncMock(return_value=(1, None, {"security": bad_log_ch}, ["messages"]))

        fake_conn = MagicMock()
        fake_conn.execute = AsyncMock()
        fake_conn.commit = AsyncMock()
        fake_ctx = MagicMock()
        fake_ctx.__aenter__ = AsyncMock(return_value=fake_conn)
        fake_ctx.__aexit__ = AsyncMock(return_value=False)

        with patch("src.cogs.admin.db.get_health_metrics", new=AsyncMock(return_value={"latency_ms": 1.2, "journal_mode": "WAL"})), \
             patch("src.cogs.admin.db.get_guild_settings", new=AsyncMock(return_value={})), \
             patch("src.cogs.admin.db.get_trusted_members", new=AsyncMock(return_value=[])), \
             patch("src.cogs.admin.db.get_all_quarantined", new=AsyncMock(return_value=[])), \
             patch("src.cogs.admin.db.get_all_guild_log_channels", new=AsyncMock(return_value=[{"guild_id": 555666777, "log_type": "stale_key", "channel_id": 999999}, {"guild_id": 555666777, "log_type": "security", "channel_id": 444444}])), \
             patch("src.cogs.admin.db.get_connection", return_value=fake_ctx), \
             patch("src.cogs.admin.db.set_alert_channel", new=AsyncMock()), \
             patch("src.cogs.admin.db.log_admin_action", new=AsyncMock()):
            embed = await admin_cog.run_autofix(guild, actor, create_missing_logs=False)

        self.assertIn("Total System Diagnosis", embed.title)
        bad_log_ch.set_permissions.assert_awaited_once()
        bot.tree.clear_commands.assert_called_once_with(guild=guild)
        bot.tree.sync.assert_awaited_once_with(guild=guild)
        self.assertTrue(hasattr(short_cog, "cmd_short_autofix"))
        self.assertLessEqual(len(short_cog.cmd_short_autofix.description), 100)

    def test_all_slash_commands_meet_discord_limits(self):
        import inspect
        from unittest.mock import MagicMock
        from discord import app_commands
        from discord.ext import commands
        from src.cogs.admin import SecurityAdmin, ShortCommands
        from src.cogs.control_center import ControlCenter
        from src.cogs.quarantine import QuarantineSystem
        from src.cogs.help import SecurityHelp

        bot = MagicMock(spec=commands.Bot)
        admin = SecurityAdmin(bot)
        cogs = [admin, ShortCommands(bot, admin), ControlCenter(bot), QuarantineSystem(bot), SecurityHelp(bot)]

        checked = 0

        def _check(cmd):
            nonlocal checked
            if isinstance(cmd, app_commands.Group):
                self.assertLessEqual(len(cmd.description), 100, f"Group {cmd.name} description > 100 chars")
                for sub in cmd.commands:
                    _check(sub)
            else:
                checked += 1
                self.assertLessEqual(len(cmd.description), 100, f"Command /{cmd.name} description > 100 chars")
                self.assertTrue(inspect.iscoroutinefunction(cmd.callback), f"Command /{cmd.name} callback is not async")
                for param in cmd.parameters:
                    self.assertLessEqual(len(param.description or ""), 100, f"Param {param.name} in /{cmd.name} > 100 chars")

        for cog in cogs:
            for cmd in cog.get_app_commands():
                _check(cmd)

        self.assertGreaterEqual(checked, 10)


if __name__ == "__main__":
    unittest.main()
