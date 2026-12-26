"""
火焰 DC 機器人（火焰出品）
功能：防詐、迎賓、身分組、定時公告、抽獎（含定時/語音房/推廣）、推廣系統、上傳載點、私人語音房、人數頻道、機器人檢查、開版試用 15 天。

金鑰只從環境變數 / .env 讀取，程式碼裡不要寫真金鑰。
"""

from __future__ import annotations

import json
import os
import random
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import secrets
import string
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlparse
from zoneinfo import ZoneInfo

import aiohttp
import discord
from discord import app_commands
from discord.ext import commands, tasks
from dotenv import load_dotenv

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "flame_dc_bot.db"
BLOCKLIST_PATH = BASE_DIR / "blocklist.txt"
TAIPEI = ZoneInfo("Asia/Taipei")
TRIAL_DAYS = 15
BRAND = "火焰出品"
COLOR = discord.Color.from_rgb(0xE8, 0x6B, 0x1E)  # 火焰橘

TOKEN = os.getenv("DISCORD_TOKEN", "").strip()
ACTIVATION_CODE = os.getenv("ACTIVATION_CODE", "").strip()
URLHAUS_AUTH_KEY = os.getenv("URLHAUS_AUTH_KEY", "").strip()
TEST_GUILD_ID = os.getenv("TEST_GUILD_ID", "").strip()

# 白名單網域：這些網域的連結不刪（子網域也算）
WHITELIST_DOMAINS = {
    "discord.com",
    "discord.gg",
    "discordapp.com",
    "youtube.com",
    "youtu.be",
    "google.com",
    "facebook.com",
    "instagram.com",
    "line.me",
    "shopee.tw",
}

# 常見釣魚特徵（網域包含這些字串就擋）
SUSPICIOUS_DOMAIN_PARTS = (
    "discord-nitro",
    "discordnitro",
    "free-nitro",
    "nitro-free",
    "discord-gift",
    "discordgift",
    "steamcommunilty",
    "steamcommunlty",
    "dlscord",
    "discrod",
    "discorcl",
    "xn--",  # punycode 仿冒網域
)

# 訊息有連結 + 這些關鍵字，視為釣魚
PHISHING_KEYWORDS = (
    "free nitro",
    "免費 nitro",
    "免費nitro",
    "領取 nitro",
    "nitro gift",
    "claim your",
    "免費領取",
    "點連結領",
    "中獎了點",
    "airdrop claim",
    "免費加密貨幣",
)

URL_RE = re.compile(r"https?://[^\s<>()\[\]\"']+", re.IGNORECASE)
IP_HOST_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def load_blocklist() -> set[str]:
    """讀 blocklist.txt，一行一個要封鎖的網域，# 開頭是註解。"""
    domains: set[str] = set()
    if BLOCKLIST_PATH.exists():
        for line in BLOCKLIST_PATH.read_text(encoding="utf-8").splitlines():
            line = line.strip().lower()
            if line and not line.startswith("#"):
                domains.add(line)
    return domains


BLOCKED_DOMAINS = load_blocklist()


# ---------------------------------------------------------------- 資料庫
def db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with db() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS guilds (
                guild_id INTEGER PRIMARY KEY,
                trial_start TEXT NOT NULL,
                activated INTEGER NOT NULL DEFAULT 0,
                welcome_channel_id INTEGER,
                log_channel_id INTEGER,
                auto_role_id INTEGER,
                antiphish INTEGER NOT NULL DEFAULT 1,
                welcome_message TEXT,
                trial_reminded_date TEXT,
                expired_notified INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS announcements (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                guild_id INTEGER NOT NULL,
                channel_id INTEGER NOT NULL,
                content TEXT NOT NULL,
                image_url TEXT,
                frequency TEXT NOT NULL,          -- once / daily / weekly
                time_hhmm TEXT NOT NULL,          -- 台灣時間 HH:MM
                weekday INTEGER,                  -- 0=週一 ... 6=週日（weekly 用）
                run_date TEXT,                    -- YYYY-MM-DD（once 用）
                last_run_date TEXT,
                enabled INTEGER NOT NULL DEFAULT 1
            );
            CREATE TABLE IF NOT EXISTS giveaways (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                guild_id INTEGER NOT NULL,
                channel_id INTEGER NOT NULL,
                message_id INTEGER,
                prize TEXT NOT NULL,
                winners INTEGER NOT NULL DEFAULT 1,
                ends_at TEXT NOT NULL,            -- UTC ISO
                ended INTEGER NOT NULL DEFAULT 0,
                host_id INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS giveaway_entries (
                giveaway_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                PRIMARY KEY (giveaway_id, user_id)
            );
            CREATE TABLE IF NOT EXISTS promo_tasks (
                id INTEGER PRIMARY KEY AUTOINCREMENT, guild_id INTEGER NOT NULL,
                title TEXT NOT NULL, description TEXT NOT NULL,
                serial_prefix TEXT NOT NULL DEFAULT 'FLAME', enabled INTEGER NOT NULL DEFAULT 1,
                created_by INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS promo_claims (
                task_id INTEGER NOT NULL, user_id INTEGER NOT NULL, serial TEXT NOT NULL UNIQUE,
                claimed_at TEXT NOT NULL, PRIMARY KEY(task_id,user_id));
            CREATE TABLE IF NOT EXISTS uploads (
                id INTEGER PRIMARY KEY AUTOINCREMENT, guild_id INTEGER NOT NULL,
                channel_id INTEGER NOT NULL, message_id INTEGER, title TEXT NOT NULL,
                filename TEXT NOT NULL, url TEXT NOT NULL, size INTEGER NOT NULL,
                uploader_id INTEGER NOT NULL, created_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS private_voice_rooms (
                channel_id INTEGER PRIMARY KEY, guild_id INTEGER NOT NULL, owner_id INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS scheduled_giveaways (
                id INTEGER PRIMARY KEY AUTOINCREMENT, guild_id INTEGER NOT NULL,
                channel_id INTEGER NOT NULL, prize TEXT NOT NULL, winners INTEGER NOT NULL DEFAULT 1,
                duration_minutes INTEGER NOT NULL, start_at TEXT NOT NULL,
                required_role_id INTEGER, serial_prize TEXT, host_id INTEGER NOT NULL,
                started INTEGER NOT NULL DEFAULT 0, cancelled INTEGER NOT NULL DEFAULT 0);
            """
        )
        # 舊資料庫升級：補新欄位（已存在就跳過）
        def add_col(table,col,decl):
            cols=[r[1] for r in conn.execute(f"PRAGMA table_info({table})")]
            if col not in cols: conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {decl}")
        for col,decl in [("member_count_channel_id","INTEGER"),("member_count_template","TEXT"),
                         ("voice_lobby_id","INTEGER"),("voice_category_id","INTEGER")]:
            add_col("guilds",col,decl)
        for col,decl in [("kind","TEXT NOT NULL DEFAULT 'button'"),("required_role_id","INTEGER"),
                         ("voice_channel_id","INTEGER"),("promo_task_id","INTEGER"),("serial_prize","TEXT")]:
            add_col("giveaways",col,decl)


def ensure_guild(guild_id: int) -> sqlite3.Row:
    """伺服器第一次用到時建立紀錄，試用 15 天從這一刻起算。"""
    with db() as conn:
        row = conn.execute(
            "SELECT * FROM guilds WHERE guild_id = ?", (guild_id,)
        ).fetchone()
        if row is None:
            conn.execute(
                "INSERT INTO guilds (guild_id, trial_start) VALUES (?, ?)",
                (guild_id, datetime.now(timezone.utc).isoformat()),
            )
            row = conn.execute(
                "SELECT * FROM guilds WHERE guild_id = ?", (guild_id,)
            ).fetchone()
    return row


def update_guild(guild_id: int, **fields) -> None:
    ensure_guild(guild_id)
    cols = ", ".join(f"{k} = ?" for k in fields)
    with db() as conn:
        conn.execute(
            f"UPDATE guilds SET {cols} WHERE guild_id = ?",
            (*fields.values(), guild_id),
        )


# ---------------------------------------------------------------- 試用 / 開版
def trial_expiry(row: sqlite3.Row) -> datetime:
    start = datetime.fromisoformat(row["trial_start"])
    return start + timedelta(days=TRIAL_DAYS)


def is_active(row: sqlite3.Row) -> bool:
    """已開版，或還在 15 天試用期內，就能用全部功能。"""
    if row["activated"]:
        return True
    return datetime.now(timezone.utc) < trial_expiry(row)


def trial_days_left(row: sqlite3.Row) -> int:
    left = trial_expiry(row) - datetime.now(timezone.utc)
    return max(0, left.days + (1 if left.seconds > 0 else 0))


async def require_active(interaction: discord.Interaction) -> bool:
    """試用到期又沒開版時擋下功能，並告訴管理員怎麼開版。"""
    if interaction.guild is None:
        await interaction.response.send_message("這個指令只能在伺服器裡用。", ephemeral=True)
        return False
    row = ensure_guild(interaction.guild.id)
    if is_active(row):
        return True
    await interaction.response.send_message(
        "🔥 15 天免費試用已到期，功能已暫停。\n"
        "開版後即可一直使用：請聯絡火焰出品取得開版碼，"
        "再由管理員輸入 `/開版啟用`。\n"
        "設定會保留 30 天，開版後不用重設。",
        ephemeral=True,
    )
    return False


# ---------------------------------------------------------------- 機器人本體
intents = discord.Intents.default()
intents.members = True          # 迎賓需要（開發者後台要開 Server Members Intent）
intents.message_content = True  # 防詐看連結需要（要開 Message Content Intent）

bot = commands.Bot(command_prefix="!", intents=intents)

# 違規次數（記憶體，3 次就暫時禁言 10 分鐘）
violation_counts: dict[tuple[int, int], int] = {}


@bot.event
async def on_ready() -> None:
    init_db()
    for guild in bot.guilds:
        ensure_guild(guild.id)
    if TEST_GUILD_ID.isdigit():
        guild_obj = discord.Object(id=int(TEST_GUILD_ID))
        bot.tree.copy_global_to(guild=guild_obj)
        await bot.tree.sync(guild=guild_obj)
    else:
        await bot.tree.sync()
    if not background_loop.is_running():
        background_loop.start()
    print(f"🔥 {bot.user} 已上線，服務 {len(bot.guilds)} 個伺服器")


@bot.event
async def on_guild_join(guild: discord.Guild) -> None:
    row = ensure_guild(guild.id)
    channel = guild.system_channel
    if channel and channel.permissions_for(guild.me).send_messages:
        expiry = trial_expiry(row).astimezone(TAIPEI).strftime("%Y-%m-%d")
        await channel.send(
            f"🔥 感謝邀請火焰 DC 機器人（{BRAND}）！\n"
            f"免費試用 15 天，到 {expiry}。試用期間開版就能一直免費使用。\n"
            "管理員先輸入 `/說明` 看指令，再設定迎賓頻道與紀錄頻道。"
        )


# ---------------------------------------------------------------- 防詐
def domain_of(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def is_whitelisted(domain: str) -> bool:
    return any(domain == d or domain.endswith("." + d) for d in WHITELIST_DOMAINS)


def local_phishing_reason(message_text: str) -> str | None:
    """本機規則判斷，回傳擋下原因；沒問題回 None。"""
    urls = URL_RE.findall(message_text)
    if not urls:
        return None
    lowered = message_text.lower()
    has_keyword = any(k in lowered for k in PHISHING_KEYWORDS)
    for url in urls:
        domain = domain_of(url)
        if not domain or is_whitelisted(domain):
            continue
        if domain in BLOCKED_DOMAINS or any(
            domain.endswith("." + d) for d in BLOCKED_DOMAINS
        ):
            return f"封鎖名單網域：{domain}"
        if any(part in domain for part in SUSPICIOUS_DOMAIN_PARTS):
            return f"疑似仿冒網域：{domain}"
        if IP_HOST_RE.match(domain):
            return f"直接用 IP 的連結：{domain}"
        if has_keyword:
            return f"釣魚關鍵字＋陌生連結：{domain}"
    return None


async def urlhaus_reason(url: str) -> str | None:
    """有設定 URLHAUS_AUTH_KEY 時，再比對 URLhaus 惡意網址資料庫。"""
    if not URLHAUS_AUTH_KEY:
        return None
    try:
        timeout = aiohttp.ClientTimeout(total=3)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.post(
                "https://urlhaus-api.abuse.ch/v1/url/",
                data={"url": url},
                headers={"Auth-Key": URLHAUS_AUTH_KEY},
            ) as resp:
                if resp.status != 200:
                    return None
                data = await resp.json(content_type=None)
        if data.get("query_status") == "ok":
            return "URLhaus 惡意網址資料庫命中"
    except Exception:
        return None  # 查不到就放行，不擋正常聊天
    return None


@bot.event
async def on_message(message: discord.Message) -> None:
    if message.author.bot or message.guild is None:
        return
    row = ensure_guild(message.guild.id)
    if not row["antiphish"] or not is_active(row):
        return
    # 管理員與有管理訊息權限的人不擋
    member = message.author
    if isinstance(member, discord.Member) and (
        member.guild_permissions.administrator
        or member.guild_permissions.manage_messages
    ):
        return

    reason = local_phishing_reason(message.content)
    if reason is None:
        for url in URL_RE.findall(message.content):
            if not is_whitelisted(domain_of(url)):
                reason = await urlhaus_reason(url)
                if reason:
                    break
    if reason is None:
        return

    try:
        await message.delete()
    except discord.Forbidden:
        return  # 機器人權限不足或身分組位置太低

    key = (message.guild.id, message.author.id)
    violation_counts[key] = violation_counts.get(key, 0) + 1
    count = violation_counts[key]

    warn = await message.channel.send(
        f"🛡️ {message.author.mention} 你的訊息含疑似詐騙／釣魚連結，已自動刪除。（第 {count} 次）"
    )
    await warn.delete(delay=10)

    # 第 3 次起暫時禁言 10 分鐘（需要機器人有「管理成員逾時」權限）
    if count >= 3 and isinstance(member, discord.Member):
        try:
            await member.timeout(
                timedelta(minutes=10), reason="多次張貼疑似釣魚連結"
            )
        except discord.Forbidden:
            pass

    if row["log_channel_id"]:
        log_channel = message.guild.get_channel(row["log_channel_id"])
        if isinstance(log_channel, discord.TextChannel):
            embed = discord.Embed(title="🛡️ 防詐攔截", color=COLOR)
            embed.add_field(name="成員", value=f"{message.author}（{message.author.id}）")
            embed.add_field(name="頻道", value=message.channel.mention)
            embed.add_field(name="原因", value=reason)
            embed.add_field(
                name="原訊息", value=message.content[:1000] or "（空）", inline=False
            )
            await log_channel.send(embed=embed)


# ---------------------------------------------------------------- 迎賓
@bot.event
async def on_member_join(member: discord.Member) -> None:
    await update_member_count(member.guild)
    row = ensure_guild(member.guild.id)
    if not is_active(row):
        return
    if row["auto_role_id"]:
        role = member.guild.get_role(row["auto_role_id"])
        if role:
            try:
                await member.add_roles(role, reason="迎賓自動身分組")
            except discord.Forbidden:
                pass
    if row["welcome_channel_id"]:
        channel = member.guild.get_channel(row["welcome_channel_id"])
        if isinstance(channel, discord.TextChannel):
            text = row["welcome_message"] or "歡迎 {member} 加入 {server}！你是第 {count} 位成員 🎉"
            text = (
                text.replace("{member}", member.mention)
                .replace("{server}", member.guild.name)
                .replace("{count}", str(member.guild.member_count or ""))
            )
            embed = discord.Embed(title="👋 迎賓", description=text, color=COLOR)
            embed.set_thumbnail(url=member.display_avatar.url)
            embed.set_footer(text=BRAND)
            await channel.send(embed=embed)


async def update_member_count(guild: discord.Guild) -> bool:
    row=ensure_guild(guild.id)
    if not row["member_count_channel_id"]: return False
    ch=guild.get_channel(row["member_count_channel_id"])
    if ch is None: return False
    template=row["member_count_template"] or "👥 人數：{count}"
    name=template.replace("{count}",str(guild.member_count or 0))[:100]
    if ch.name==name: return True
    try:
        await ch.edit(name=name, reason="更新人數頻道"); return True
    except (discord.Forbidden,discord.HTTPException): return False

@bot.event
async def on_member_remove(member: discord.Member) -> None:
    await update_member_count(member.guild)

# ---------------------------------------------------------------- 按鈕互動（身分組 / 抽獎）
@bot.event
async def on_interaction(interaction: discord.Interaction) -> None:
    if interaction.type != discord.InteractionType.component:
        return
    custom_id = (interaction.data or {}).get("custom_id", "")
    if interaction.guild is None or not isinstance(interaction.user, discord.Member):
        return

    if custom_id.startswith("flame_role:"):
        if not await require_active(interaction):
            return
        role_id = int(custom_id.split(":", 1)[1])
        role = interaction.guild.get_role(role_id)
        if role is None:
            await interaction.response.send_message("這個身分組已被刪除。", ephemeral=True)
            return
        try:
            if role in interaction.user.roles:
                await interaction.user.remove_roles(role, reason="自助領取面板")
                await interaction.response.send_message(
                    f"已移除身分組「{role.name}」。", ephemeral=True
                )
            else:
                await interaction.user.add_roles(role, reason="自助領取面板")
                await interaction.response.send_message(
                    f"已領取身分組「{role.name}」🎉", ephemeral=True
                )
        except discord.Forbidden:
            await interaction.response.send_message(
                "機器人權限不足：請把機器人的身分組拖到要管理的身分組上方。",
                ephemeral=True,
            )

    elif custom_id.startswith("flame_promo:"):
        if not await require_active(interaction): return
        task_id=int(custom_id.split(":",1)[1])
        with db() as conn:
            task=conn.execute("SELECT * FROM promo_tasks WHERE id=? AND guild_id=? AND enabled=1",(task_id,interaction.guild.id)).fetchone()
            if task is None:
                await interaction.response.send_message("這個推廣任務已結束。",ephemeral=True); return
            old=conn.execute("SELECT serial FROM promo_claims WHERE task_id=? AND user_id=?",(task_id,interaction.user.id)).fetchone()
            if old:
                await interaction.response.send_message(f"你已完成，序號：`{old['serial']}`",ephemeral=True); return
            alphabet=string.ascii_uppercase+string.digits
            serial=f"{task['serial_prefix']}-"+"".join(secrets.choice(alphabet) for _ in range(4))+"-"+"".join(secrets.choice(alphabet) for _ in range(4))
            conn.execute("INSERT INTO promo_claims(task_id,user_id,serial,claimed_at) VALUES(?,?,?,?)",(task_id,interaction.user.id,serial,datetime.now(timezone.utc).isoformat()))
        await interaction.response.send_message(f"📣 推廣任務完成！你的序號：`{serial}`（請保存，不要公開）",ephemeral=True)
    elif custom_id.startswith("flame_giveaway:"):
        if not await require_active(interaction):
            return
        giveaway_id = int(custom_id.split(":", 1)[1])
        with db() as conn:
            giveaway = conn.execute(
                "SELECT * FROM giveaways WHERE id = ?", (giveaway_id,)
            ).fetchone()
            if giveaway is None or giveaway["ended"]:
                await interaction.response.send_message("這場抽獎已結束。", ephemeral=True)
                return
            if giveaway["required_role_id"] and interaction.guild.get_role(giveaway["required_role_id"]) not in interaction.user.roles:
                await interaction.response.send_message("這場抽獎限定指定身分組參加。",ephemeral=True); return
            if giveaway["promo_task_id"]:
                done=conn.execute("SELECT 1 FROM promo_claims WHERE task_id=? AND user_id=?",(giveaway["promo_task_id"],interaction.user.id)).fetchone()
                if not done:
                    await interaction.response.send_message("先完成推廣任務領序號，才能參加這場推廣抽獎。",ephemeral=True); return
            cur = conn.execute(
                "INSERT OR IGNORE INTO giveaway_entries (giveaway_id, user_id) VALUES (?, ?)",
                (giveaway_id, interaction.user.id),
            )
            total = conn.execute(
                "SELECT COUNT(*) AS c FROM giveaway_entries WHERE giveaway_id = ?",
                (giveaway_id,),
            ).fetchone()["c"]
        if cur.rowcount:
            await interaction.response.send_message(
                f"🎁 已參加抽獎！目前共 {total} 人參加。", ephemeral=True
            )
        else:
            await interaction.response.send_message("你已經參加過了。", ephemeral=True)


# ---------------------------------------------------------------- 指令：說明 / 試用 / 開版
@bot.tree.command(name="說明", description="火焰 DC 機器人指令說明")
async def help_cmd(interaction: discord.Interaction) -> None:
    embed = discord.Embed(title="🔥 火焰 DC 機器人", color=COLOR)
    embed.description = (
        "**管理員設定**\n"
        "`/迎賓頻道設定` `/迎賓訊息設定` `/自動身分組設定` `/紀錄頻道設定` `/防詐開關`\n"
        "`/身分組面板` 建立按鈕領取身分組面板\n"
        "`/定時公告新增` `/定時公告列表` `/定時公告刪除`\n"
        "`/抽獎開始` `/定時抽獎新增` `/語音房抽獎` `/推廣抽獎開始` `/抽獎管理`\n"
        "`/推廣任務新增` `/推廣面板` `/上傳載點` `/載點列表`\n"
        "`/私人語音設定` `/語音房鎖定` `/語音房改名` `/人數頻道設定` `/機器人檢查`\n\n"
        "**試用與開版**\n"
        "`/試用狀態` 看剩幾天；`/開版啟用` 輸入開版碼後一直使用\n\n"
        "防詐會自動刪除釣魚連結，管理員不受影響。"
    )
    embed.set_footer(text=BRAND)
    await interaction.response.send_message(embed=embed, ephemeral=True)


@bot.tree.command(name="試用狀態", description="查看試用天數與開版狀態")
async def trial_status(interaction: discord.Interaction) -> None:
    if interaction.guild is None:
        await interaction.response.send_message("只能在伺服器裡用。", ephemeral=True)
        return
    row = ensure_guild(interaction.guild.id)
    if row["activated"]:
        text = "✅ 已開版，可一直使用全部功能。"
    elif is_active(row):
        expiry = trial_expiry(row).astimezone(TAIPEI).strftime("%Y-%m-%d %H:%M")
        text = f"🆓 免費試用中，還剩約 {trial_days_left(row)} 天（到 {expiry}）。\n開版後就能一直使用，管理員輸入 `/開版啟用`。"
    else:
        text = "⏰ 試用已到期，功能暫停。請聯絡火焰出品取得開版碼，再輸入 `/開版啟用`。"
    await interaction.response.send_message(text, ephemeral=True)


@bot.tree.command(name="開版啟用", description="輸入開版碼，啟用後一直使用（管理員）")
@app_commands.describe(開版碼="購買開版後取得的啟用碼")
@app_commands.checks.has_permissions(administrator=True)
async def activate(interaction: discord.Interaction, 開版碼: str) -> None:
    if interaction.guild is None:
        await interaction.response.send_message("只能在伺服器裡用。", ephemeral=True)
        return
    if not ACTIVATION_CODE:
        await interaction.response.send_message(
            "尚未設定開版碼：請機器人擁有者在 .env 設定 ACTIVATION_CODE 後重啟。",
            ephemeral=True,
        )
        return
    if 開版碼.strip() != ACTIVATION_CODE:
        await interaction.response.send_message("開版碼不正確。", ephemeral=True)
        return
    update_guild(interaction.guild.id, activated=1, expired_notified=0)
    await interaction.response.send_message(
        "🎉 開版成功！這個伺服器可一直使用火焰 DC 機器人全部功能。"
    )


# ---------------------------------------------------------------- 指令：迎賓 / 防詐設定
@bot.tree.command(name="迎賓頻道設定", description="設定新成員歡迎訊息頻道（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def set_welcome_channel(
    interaction: discord.Interaction, 頻道: discord.TextChannel
) -> None:
    if not await require_active(interaction):
        return
    update_guild(interaction.guild.id, welcome_channel_id=頻道.id)
    await interaction.response.send_message(f"迎賓頻道已設為 {頻道.mention}。", ephemeral=True)


@bot.tree.command(name="迎賓訊息設定", description="設定歡迎文字，可用 {member} {server} {count}（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def set_welcome_message(interaction: discord.Interaction, 文字: str) -> None:
    if not await require_active(interaction):
        return
    update_guild(interaction.guild.id, welcome_message=文字)
    await interaction.response.send_message(f"迎賓訊息已更新：\n{文字}", ephemeral=True)


@bot.tree.command(name="自動身分組設定", description="新成員加入自動給的身分組（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def set_auto_role(interaction: discord.Interaction, 身分組: discord.Role) -> None:
    if not await require_active(interaction):
        return
    update_guild(interaction.guild.id, auto_role_id=身分組.id)
    await interaction.response.send_message(
        f"自動身分組已設為「{身分組.name}」。記得把機器人身分組拖到它上方。",
        ephemeral=True,
    )


@bot.tree.command(name="紀錄頻道設定", description="防詐攔截紀錄要送到哪個頻道（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def set_log_channel(
    interaction: discord.Interaction, 頻道: discord.TextChannel
) -> None:
    if not await require_active(interaction):
        return
    update_guild(interaction.guild.id, log_channel_id=頻道.id)
    await interaction.response.send_message(f"紀錄頻道已設為 {頻道.mention}。", ephemeral=True)


@bot.tree.command(name="防詐開關", description="開啟或關閉防詐刪釣魚連結（管理員）")
@app_commands.choices(
    狀態=[
        app_commands.Choice(name="開啟", value=1),
        app_commands.Choice(name="關閉", value=0),
    ]
)
@app_commands.checks.has_permissions(administrator=True)
async def set_antiphish(
    interaction: discord.Interaction, 狀態: app_commands.Choice[int]
) -> None:
    if not await require_active(interaction):
        return
    update_guild(interaction.guild.id, antiphish=狀態.value)
    await interaction.response.send_message(f"防詐已{狀態.name}。", ephemeral=True)


# ---------------------------------------------------------------- 指令：身分組面板
@bot.tree.command(name="身分組面板", description="建立按鈕自助領取身分組面板（管理員）")
@app_commands.describe(標題="面板標題", 身分組1="第一個身分組")
@app_commands.checks.has_permissions(administrator=True)
async def role_panel(
    interaction: discord.Interaction,
    標題: str,
    身分組1: discord.Role,
    身分組2: discord.Role | None = None,
    身分組3: discord.Role | None = None,
    身分組4: discord.Role | None = None,
    身分組5: discord.Role | None = None,
) -> None:
    if not await require_active(interaction):
        return
    roles = [r for r in (身分組1, 身分組2, 身分組3, 身分組4, 身分組5) if r]
    embed = discord.Embed(
        title=f"🏷️ {標題}",
        description="按下方按鈕領取或移除身分組。",
        color=COLOR,
    )
    embed.set_footer(text=BRAND)
    view = discord.ui.View(timeout=None)
    for role in roles:
        view.add_item(
            discord.ui.Button(
                label=role.name,
                style=discord.ButtonStyle.secondary,
                custom_id=f"flame_role:{role.id}",
            )
        )
    await interaction.response.send_message(embed=embed, view=view)


# ---------------------------------------------------------------- 指令：定時公告
@bot.tree.command(name="定時公告新增", description="新增定時公告（管理員，台灣時間）")
@app_commands.describe(
    頻道="公告頻道",
    內容="公告文字",
    時間="HH:MM，例如 20:00",
    頻率="單次 / 每天 / 每週",
    星期="每週用：0=週一 ... 6=週日",
    日期="單次用：YYYY-MM-DD",
    圖片網址="選填，公告附圖",
)
@app_commands.choices(
    頻率=[
        app_commands.Choice(name="單次", value="once"),
        app_commands.Choice(name="每天", value="daily"),
        app_commands.Choice(name="每週", value="weekly"),
    ]
)
@app_commands.checks.has_permissions(administrator=True)
async def announcement_add(
    interaction: discord.Interaction,
    頻道: discord.TextChannel,
    內容: str,
    時間: str,
    頻率: app_commands.Choice[str],
    星期: int | None = None,
    日期: str | None = None,
    圖片網址: str | None = None,
) -> None:
    if not await require_active(interaction):
        return
    if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", 時間):
        await interaction.response.send_message("時間格式要像 20:00。", ephemeral=True)
        return
    if 頻率.value == "weekly" and (星期 is None or not 0 <= 星期 <= 6):
        await interaction.response.send_message(
            "每週公告要填星期：0=週一、1=週二、2=週三、3=週四、4=週五、5=週六、6=週日。",
            ephemeral=True,
        )
        return
    if 頻率.value == "once":
        try:
            datetime.strptime(日期 or "", "%Y-%m-%d")
        except ValueError:
            await interaction.response.send_message(
                "單次公告要填日期，格式 YYYY-MM-DD。", ephemeral=True
            )
            return
    with db() as conn:
        cur = conn.execute(
            "INSERT INTO announcements (guild_id, channel_id, content, image_url,"
            " frequency, time_hhmm, weekday, run_date) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                interaction.guild.id,
                頻道.id,
                內容,
                圖片網址,
                頻率.value,
                時間,
                星期,
                日期,
            ),
        )
    await interaction.response.send_message(
        f"✅ 定時公告 #{cur.lastrowid} 已建立：{頻率.name} {時間} 發到 {頻道.mention}。",
        ephemeral=True,
    )


@bot.tree.command(name="定時公告列表", description="列出定時公告（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def announcement_list(interaction: discord.Interaction) -> None:
    if interaction.guild is None:
        return
    with db() as conn:
        rows = conn.execute(
            "SELECT * FROM announcements WHERE guild_id = ? AND enabled = 1 ORDER BY id",
            (interaction.guild.id,),
        ).fetchall()
    if not rows:
        await interaction.response.send_message("目前沒有定時公告。", ephemeral=True)
        return
    freq_name = {"once": "單次", "daily": "每天", "weekly": "每週"}
    lines = [
        f"#{r['id']} {freq_name[r['frequency']]} {r['time_hhmm']} "
        f"<#{r['channel_id']}>：{r['content'][:60]}"
        for r in rows
    ]
    await interaction.response.send_message("\n".join(lines), ephemeral=True)


@bot.tree.command(name="定時公告刪除", description="刪除定時公告（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def announcement_delete(interaction: discord.Interaction, 編號: int) -> None:
    if interaction.guild is None:
        return
    with db() as conn:
        cur = conn.execute(
            "UPDATE announcements SET enabled = 0 WHERE id = ? AND guild_id = ?",
            (編號, interaction.guild.id),
        )
    text = f"已刪除定時公告 #{編號}。" if cur.rowcount else "找不到這個編號。"
    await interaction.response.send_message(text, ephemeral=True)


# ---------------------------------------------------------------- 指令：抽獎
async def finish_giveaway(giveaway: sqlite3.Row, reroll: bool = False) -> None:
    guild = bot.get_guild(giveaway["guild_id"])
    if guild is None:
        return
    channel = guild.get_channel(giveaway["channel_id"])
    if not isinstance(channel, discord.TextChannel):
        return
    with db() as conn:
        entries = [
            r["user_id"]
            for r in conn.execute(
                "SELECT user_id FROM giveaway_entries WHERE giveaway_id = ?",
                (giveaway["id"],),
            ).fetchall()
        ]
        conn.execute(
            "UPDATE giveaways SET ended = 1 WHERE id = ?", (giveaway["id"],)
        )
    if not entries:
        await channel.send(f"🎁 抽獎「{giveaway['prize']}」結束，沒有人參加。")
        return
    winners = random.sample(entries, min(giveaway["winners"], len(entries)))
    mentions = "、".join(f"<@{uid}>" for uid in winners)
    title = "🎁 抽獎重抽結果" if reroll else "🎁 抽獎結果"
    await channel.send(f"{title}：恭喜 {mentions} 抽中「{giveaway['prize']}」🎉")
    if giveaway["serial_prize"]:
        for uid in winners:
            member=guild.get_member(uid)
            if member:
                try: await member.send(f"🎁 你抽中「{giveaway['prize']}」，序號：`{giveaway['serial_prize']}`")
                except discord.Forbidden: pass
    if giveaway["message_id"]:
        try:
            msg = await channel.fetch_message(giveaway["message_id"])
            embed = discord.Embed(
                title="🎁 抽獎已結束",
                description=f"獎品：{giveaway['prize']}\n中獎：{mentions}",
                color=COLOR,
            )
            await msg.edit(embed=embed, view=None)
        except discord.NotFound:
            pass


@bot.tree.command(name="抽獎開始", description="開始抽獎（管理員）")
@app_commands.describe(獎品="獎品名稱", 分鐘="幾分鐘後開獎", 中獎人數="抽幾位，預設 1")
@app_commands.checks.has_permissions(administrator=True)
async def giveaway_start(
    interaction: discord.Interaction,
    獎品: str,
    分鐘: int,
    中獎人數: int = 1,
    限定身分組: discord.Role | None = None,
    序號獎品: str | None = None,
) -> None:
    if not await require_active(interaction):
        return
    if 分鐘 < 1 or 中獎人數 < 1:
        await interaction.response.send_message("分鐘與中獎人數至少 1。", ephemeral=True)
        return
    ends_at = datetime.now(timezone.utc) + timedelta(minutes=分鐘)
    with db() as conn:
        cur = conn.execute(
            "INSERT INTO giveaways (guild_id, channel_id, prize, winners, ends_at, host_id, required_role_id, serial_prize)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (interaction.guild.id, interaction.channel_id, 獎品, 中獎人數, ends_at.isoformat(), interaction.user.id,
             限定身分組.id if 限定身分組 else None, 序號獎品),
        )
        giveaway_id = cur.lastrowid
    embed = discord.Embed(
        title="🎁 抽獎",
        description=(
            f"獎品：**{獎品}**\n中獎人數：{中獎人數}\n"
            f"開獎：<t:{int(ends_at.timestamp())}:R>\n按下方按鈕參加！"
        ),
        color=COLOR,
    )
    embed.set_footer(text=f"{BRAND}・抽獎 #{giveaway_id}")
    view = discord.ui.View(timeout=None)
    view.add_item(
        discord.ui.Button(
            label="🎁 參加抽獎",
            style=discord.ButtonStyle.success,
            custom_id=f"flame_giveaway:{giveaway_id}",
        )
    )
    await interaction.response.send_message(embed=embed, view=view)
    message = await interaction.original_response()
    with db() as conn:
        conn.execute(
            "UPDATE giveaways SET message_id = ? WHERE id = ?",
            (message.id, giveaway_id),
        )


@bot.tree.command(name="抽獎結束", description="提早結束抽獎並開獎（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def giveaway_end(interaction: discord.Interaction, 編號: int) -> None:
    if interaction.guild is None:
        return
    with db() as conn:
        row = conn.execute(
            "SELECT * FROM giveaways WHERE id = ? AND guild_id = ? AND ended = 0",
            (編號, interaction.guild.id),
        ).fetchone()
    if row is None:
        await interaction.response.send_message("找不到進行中的這個抽獎。", ephemeral=True)
        return
    await interaction.response.send_message("開獎中…", ephemeral=True)
    await finish_giveaway(row)


@bot.tree.command(name="抽獎重抽", description="已結束抽獎重新抽中獎者（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def giveaway_reroll(interaction: discord.Interaction, 編號: int) -> None:
    if interaction.guild is None:
        return
    with db() as conn:
        row = conn.execute(
            "SELECT * FROM giveaways WHERE id = ? AND guild_id = ?",
            (編號, interaction.guild.id),
        ).fetchone()
    if row is None:
        await interaction.response.send_message("找不到這個抽獎。", ephemeral=True)
        return
    await interaction.response.send_message("重抽中…", ephemeral=True)
    await finish_giveaway(row, reroll=True)



# ---------------------------------------------------------------- 推廣系統 / 載點 / 語音房 / 人數 / 檢查 / 進階抽獎
@bot.tree.command(name="推廣任務新增", description="新增推廣任務，成員完成領序號（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def promo_add(interaction: discord.Interaction, 標題: str, 說明: str, 序號前綴: str = "FLAME"):
    if not await require_active(interaction): return
    prefix=re.sub(r"[^A-Za-z0-9]","",序號前綴).upper()[:10] or "FLAME"
    with db() as conn:
        cur=conn.execute("INSERT INTO promo_tasks(guild_id,title,description,serial_prefix,created_by) VALUES(?,?,?,?,?)",
                         (interaction.guild.id,標題,說明,prefix,interaction.user.id))
    await interaction.response.send_message(f"📣 推廣任務 #{cur.lastrowid} 已建立，用 `/推廣面板` 發到頻道。",ephemeral=True)

@bot.tree.command(name="推廣面板", description="把推廣任務面板發到目前頻道（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def promo_panel(interaction: discord.Interaction, 任務編號: int):
    if not await require_active(interaction): return
    with db() as conn:
        task=conn.execute("SELECT * FROM promo_tasks WHERE id=? AND guild_id=? AND enabled=1",(任務編號,interaction.guild.id)).fetchone()
    if task is None:
        await interaction.response.send_message("找不到進行中的推廣任務。",ephemeral=True); return
    embed=discord.Embed(title=f"📣 {task['title']}",description=task["description"]+"\n\n完成後按下方按鈕領序號（每人一次）。",color=COLOR)
    embed.set_footer(text=f"{BRAND}・推廣任務 #{task['id']}")
    view=discord.ui.View(timeout=None)
    view.add_item(discord.ui.Button(label="✅ 完成任務領序號",style=discord.ButtonStyle.success,custom_id=f"flame_promo:{task['id']}"))
    await interaction.response.send_message(embed=embed,view=view)

@bot.tree.command(name="推廣任務列表", description="列出推廣任務與完成人數（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def promo_list(interaction: discord.Interaction):
    with db() as conn:
        rows=conn.execute("SELECT t.*,(SELECT COUNT(*) FROM promo_claims c WHERE c.task_id=t.id) n FROM promo_tasks t WHERE guild_id=? ORDER BY id",(interaction.guild.id,)).fetchall()
    text="\n".join(f"#{r['id']} {'進行中' if r['enabled'] else '已結束'} {r['title']}・完成 {r['n']} 人" for r in rows) or "目前沒有推廣任務。"
    await interaction.response.send_message(text,ephemeral=True)

@bot.tree.command(name="推廣任務結束", description="結束推廣任務（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def promo_end(interaction: discord.Interaction, 任務編號: int):
    with db() as conn:
        cur=conn.execute("UPDATE promo_tasks SET enabled=0 WHERE id=? AND guild_id=?",(任務編號,interaction.guild.id))
    await interaction.response.send_message("已結束。" if cur.rowcount else "找不到任務。",ephemeral=True)

@bot.tree.command(name="上傳載點", description="上傳檔案做成載點小卡（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def upload_carrier(interaction: discord.Interaction, 標題: str, 檔案: discord.Attachment, 說明: str = ""):
    if not await require_active(interaction): return
    embed=discord.Embed(title=f"📦 {標題}",description=(說明+"\n\n" if 說明 else "")+f"檔案：**{檔案.filename}**（{檔案.size/1024:.1f} KB）\n[⬇️ 一鍵下載]({檔案.url})",color=COLOR)
    embed.set_footer(text=BRAND)
    await interaction.response.send_message(embed=embed)
    msg=await interaction.original_response()
    with db() as conn:
        conn.execute("INSERT INTO uploads(guild_id,channel_id,message_id,title,filename,url,size,uploader_id,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
                     (interaction.guild.id,interaction.channel_id,msg.id,標題,檔案.filename,檔案.url,檔案.size,interaction.user.id,datetime.now(timezone.utc).isoformat()))

@bot.tree.command(name="載點列表", description="列出最近上傳的載點")
async def upload_list(interaction: discord.Interaction):
    with db() as conn:
        rows=conn.execute("SELECT * FROM uploads WHERE guild_id=? ORDER BY id DESC LIMIT 10",(interaction.guild.id,)).fetchall()
    text="\n".join(f"#{r['id']} [{r['title']}]({r['url']})・{r['filename']}" for r in rows) or "目前沒有載點。"
    await interaction.response.send_message(text,ephemeral=True)

@bot.tree.command(name="私人語音設定", description="設定私人語音房大廳（管理員）")
@app_commands.describe(大廳="成員加入這個語音頻道就自動開房", 分類="新房間放在哪個分類，不填用大廳分類")
@app_commands.checks.has_permissions(administrator=True)
async def private_voice_setup(interaction: discord.Interaction, 大廳: discord.VoiceChannel, 分類: discord.CategoryChannel | None = None):
    if not await require_active(interaction): return
    update_guild(interaction.guild.id, voice_lobby_id=大廳.id, voice_category_id=(分類.id if 分類 else (大廳.category_id or 0)))
    await interaction.response.send_message(f"🔊 私人語音已設定：加入 {大廳.mention} 自動開房，房間沒人自動刪除。",ephemeral=True)

@bot.event
async def on_voice_state_update(member, before, after):
    if member.bot: return
    guild=member.guild; row=ensure_guild(guild.id)
    # 離開私人房且沒人 -> 刪除
    if before.channel and (after.channel is None or before.channel.id!=after.channel.id):
        with db() as conn:
            room=conn.execute("SELECT * FROM private_voice_rooms WHERE channel_id=?",(before.channel.id,)).fetchone()
        if room and len([m for m in before.channel.members if not m.bot])==0:
            try: await before.channel.delete(reason="私人語音房沒人")
            except (discord.Forbidden,discord.NotFound): pass
            with db() as conn: conn.execute("DELETE FROM private_voice_rooms WHERE channel_id=?",(before.channel.id,))
    # 加入大廳 -> 開房
    if after.channel and row["voice_lobby_id"] and after.channel.id==row["voice_lobby_id"] and is_active(row):
        category=guild.get_channel(row["voice_category_id"]) if row["voice_category_id"] else after.channel.category
        overwrites={guild.default_role: discord.PermissionOverwrite(connect=True,view_channel=True),
                    member: discord.PermissionOverwrite(connect=True,view_channel=True,manage_channels=True,move_members=True),
                    guild.me: discord.PermissionOverwrite(connect=True,view_channel=True,manage_channels=True,move_members=True)}
        try:
            room_ch=await guild.create_voice_channel(f"🔊 {member.display_name} 的房間",category=category if isinstance(category,discord.CategoryChannel) else None,overwrites=overwrites,reason="私人語音房")
            with db() as conn: conn.execute("INSERT OR REPLACE INTO private_voice_rooms(channel_id,guild_id,owner_id) VALUES(?,?,?)",(room_ch.id,guild.id,member.id))
            await member.move_to(room_ch)
        except discord.Forbidden: pass

def _my_room(interaction):
    member=interaction.user
    if not isinstance(member,discord.Member) or not member.voice or not member.voice.channel: return None,None
    ch=member.voice.channel
    with db() as conn: room=conn.execute("SELECT * FROM private_voice_rooms WHERE channel_id=?",(ch.id,)).fetchone()
    if room is None or (room["owner_id"]!=member.id and not member.guild_permissions.administrator): return ch,None
    return ch,room

@bot.tree.command(name="語音房鎖定", description="鎖定/解鎖你的私人語音房")
@app_commands.choices(動作=[app_commands.Choice(name="鎖定",value="lock"),app_commands.Choice(name="解鎖",value="unlock")])
async def voice_lock(interaction: discord.Interaction, 動作: app_commands.Choice[str]):
    ch,room=_my_room(interaction)
    if room is None:
        await interaction.response.send_message("你不在自己的私人語音房裡。",ephemeral=True); return
    await ch.set_permissions(interaction.guild.default_role,connect=(動作.value=="unlock"),view_channel=True)
    await interaction.response.send_message("🔒 已鎖定，房主可用 `/語音房允許` 放人。" if 動作.value=="lock" else "🔓 已解鎖。",ephemeral=True)

@bot.tree.command(name="語音房允許", description="允許某人進入你的私人語音房")
async def voice_allow(interaction: discord.Interaction, 成員: discord.Member):
    ch,room=_my_room(interaction)
    if room is None:
        await interaction.response.send_message("你不在自己的私人語音房裡。",ephemeral=True); return
    await ch.set_permissions(成員,connect=True,view_channel=True)
    await interaction.response.send_message(f"已允許 {成員.mention} 進入。",ephemeral=True)

@bot.tree.command(name="語音房改名", description="改你的私人語音房名稱")
async def voice_rename(interaction: discord.Interaction, 名稱: str):
    ch,room=_my_room(interaction)
    if room is None:
        await interaction.response.send_message("你不在自己的私人語音房裡。",ephemeral=True); return
    await ch.edit(name=名稱[:100])
    await interaction.response.send_message(f"已改名為「{名稱}」。",ephemeral=True)

@bot.tree.command(name="人數頻道設定", description="頻道名稱即時顯示伺服器人數（管理員）")
@app_commands.describe(頻道="建議用語音頻道", 格式="可用 {count}，例如 👥 人數：{count}")
@app_commands.checks.has_permissions(administrator=True)
async def member_count_setup(interaction: discord.Interaction, 頻道: discord.VoiceChannel, 格式: str = "👥 人數：{count}"):
    if not await require_active(interaction): return
    update_guild(interaction.guild.id, member_count_channel_id=頻道.id, member_count_template=格式)
    ok=await update_member_count(interaction.guild)
    await interaction.response.send_message("👥 人數頻道已設定並更新。" if ok else "已設定，但改名失敗：檢查機器人管理頻道權限（Discord 改名有頻率限制）。",ephemeral=True)

@bot.tree.command(name="人數頻道更新", description="手動更新人數頻道（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def member_count_refresh(interaction: discord.Interaction):
    ok=await update_member_count(interaction.guild)
    await interaction.response.send_message("已更新。" if ok else "更新失敗或尚未設定。",ephemeral=True)

@bot.tree.command(name="機器人檢查", description="檢查機器人權限與身分組位置（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def bot_check(interaction: discord.Interaction):
    guild=interaction.guild; me=guild.me; perms=me.guild_permissions; row=ensure_guild(guild.id)
    checks=[("管理身分組",perms.manage_roles),("管理訊息（防詐刪連結）",perms.manage_messages),
            ("管理成員逾時（禁言）",perms.moderate_members),("管理頻道（語音房/人數）",perms.manage_channels),
            ("移動成員（私人語音）",perms.move_members),("傳送訊息",perms.send_messages),("嵌入連結",perms.embed_links)]
    lines=[f"{'✅' if ok else '❌ 缺少'} {name}" for name,ok in checks]
    higher=[r.name for r in guild.roles if r.position>=me.top_role.position and not r.is_default() and r!=me.top_role]
    lines.append(f"機器人最高身分組：{me.top_role.name}（位置 {me.top_role.position}）")
    if higher: lines.append("⚠️ 這些身分組在機器人上方，機器人管不到："+"、".join(higher[:10])+"\n請到伺服器設定→身分組，把機器人身分組拖到它們上方。")
    lines.append(f"迎賓頻道：{'已設' if row['welcome_channel_id'] else '未設'}｜紀錄頻道：{'已設' if row['log_channel_id'] else '未設'}｜人數頻道：{'已設' if row['member_count_channel_id'] else '未設'}｜私人語音大廳：{'已設' if row['voice_lobby_id'] else '未設'}")
    wanted=discord.Permissions(manage_roles=True,manage_messages=True,moderate_members=True,manage_channels=True,move_members=True,send_messages=True,embed_links=True,read_message_history=True,connect=True,view_channel=True)
    url=discord.utils.oauth_url(bot.user.id,permissions=wanted,scopes=("bot","applications.commands"))
    lines.append(f"缺權限可點此重新授權補齊：{url}")
    await interaction.response.send_message("\n".join(lines),ephemeral=True)

@bot.tree.command(name="定時抽獎新增", description="排定時間自動開始抽獎（管理員，台灣時間）")
@app_commands.describe(開始時間="YYYY-MM-DD HH:MM（台灣時間）",持續分鐘="開始後幾分鐘開獎")
@app_commands.checks.has_permissions(administrator=True)
async def scheduled_giveaway_add(interaction: discord.Interaction, 獎品: str, 開始時間: str, 持續分鐘: int, 中獎人數: int = 1, 限定身分組: discord.Role | None = None, 序號獎品: str | None = None):
    if not await require_active(interaction): return
    try: start=datetime.strptime(開始時間,"%Y-%m-%d %H:%M").replace(tzinfo=TAIPEI)
    except ValueError:
        await interaction.response.send_message("開始時間格式要像 2026-12-27 20:00。",ephemeral=True); return
    if start<=datetime.now(TAIPEI) or 持續分鐘<1:
        await interaction.response.send_message("開始時間要在未來，持續分鐘至少 1。",ephemeral=True); return
    with db() as conn:
        cur=conn.execute("INSERT INTO scheduled_giveaways(guild_id,channel_id,prize,winners,duration_minutes,start_at,required_role_id,serial_prize,host_id) VALUES(?,?,?,?,?,?,?,?,?)",
            (interaction.guild.id,interaction.channel_id,獎品,中獎人數,持續分鐘,start.astimezone(timezone.utc).isoformat(),限定身分組.id if 限定身分組 else None,序號獎品,interaction.user.id))
    await interaction.response.send_message(f"⏰ 定時抽獎 #{cur.lastrowid} 已排定：{開始時間} 開始，{持續分鐘} 分鐘後開獎。",ephemeral=True)

@bot.tree.command(name="語音房抽獎", description="從語音頻道成員中抽獎（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def voice_giveaway(interaction: discord.Interaction, 語音頻道: discord.VoiceChannel, 獎品: str, 中獎人數: int = 1, 序號獎品: str | None = None):
    if not await require_active(interaction): return
    members=[m for m in 語音頻道.members if not m.bot]
    if not members:
        await interaction.response.send_message("這個語音頻道目前沒有人。",ephemeral=True); return
    winners=random.sample(members,min(中獎人數,len(members)))
    mentions="、".join(m.mention for m in winners)
    with db() as conn:
        cur=conn.execute("INSERT INTO giveaways(guild_id,channel_id,prize,winners,ends_at,host_id,kind,voice_channel_id,serial_prize,ended) VALUES(?,?,?,?,?,?,?,?,?,1)",
            (interaction.guild.id,interaction.channel_id,獎品,中獎人數,datetime.now(timezone.utc).isoformat(),interaction.user.id,"voice",語音頻道.id,序號獎品))
        gid=cur.lastrowid
        conn.executemany("INSERT OR IGNORE INTO giveaway_entries(giveaway_id,user_id) VALUES(?,?)",[(gid,m.id) for m in members])
    await interaction.response.send_message(f"🔊 語音房抽獎（{語音頻道.name}，共 {len(members)} 人）：恭喜 {mentions} 抽中「{獎品}」🎉")
    if 序號獎品:
        for m in winners:
            try: await m.send(f"🎁 你抽中「{獎品}」，序號：`{序號獎品}`")
            except discord.Forbidden: pass

@bot.tree.command(name="推廣抽獎開始", description="完成推廣任務的人才能參加的抽獎（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def promo_giveaway(interaction: discord.Interaction, 獎品: str, 分鐘: int, 推廣任務編號: int, 中獎人數: int = 1):
    if not await require_active(interaction): return
    ends_at=datetime.now(timezone.utc)+timedelta(minutes=max(1,分鐘))
    with db() as conn:
        task=conn.execute("SELECT * FROM promo_tasks WHERE id=? AND guild_id=?",(推廣任務編號,interaction.guild.id)).fetchone()
        if task is None:
            await interaction.response.send_message("找不到推廣任務。",ephemeral=True); return
        cur=conn.execute("INSERT INTO giveaways(guild_id,channel_id,prize,winners,ends_at,host_id,kind,promo_task_id) VALUES(?,?,?,?,?,?,?,?)",
            (interaction.guild.id,interaction.channel_id,獎品,中獎人數,ends_at.isoformat(),interaction.user.id,"promo",推廣任務編號))
        gid=cur.lastrowid
    embed=discord.Embed(title="📣🎁 推廣抽獎",description=f"獎品：**{獎品}**\n先完成推廣任務「{task['title']}」領序號，再按按鈕參加。\n開獎：<t:{int(ends_at.timestamp())}:R>",color=COLOR)
    view=discord.ui.View(timeout=None)
    view.add_item(discord.ui.Button(label="🎁 參加抽獎",style=discord.ButtonStyle.success,custom_id=f"flame_giveaway:{gid}"))
    await interaction.response.send_message(embed=embed,view=view)
    msg=await interaction.original_response()
    with db() as conn: conn.execute("UPDATE giveaways SET message_id=? WHERE id=?",(msg.id,gid))

@bot.tree.command(name="抽獎管理", description="統一管理：列出抽獎與定時抽獎（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def giveaway_manage(interaction: discord.Interaction):
    with db() as conn:
        rows=conn.execute("SELECT g.*,(SELECT COUNT(*) FROM giveaway_entries e WHERE e.giveaway_id=g.id) n FROM giveaways g WHERE guild_id=? ORDER BY id DESC LIMIT 15",(interaction.guild.id,)).fetchall()
        sched=conn.execute("SELECT * FROM scheduled_giveaways WHERE guild_id=? AND started=0 AND cancelled=0 ORDER BY id",(interaction.guild.id,)).fetchall()
    kind_name={"button":"按鈕","voice":"語音房","promo":"推廣"}
    lines=[f"#{r['id']} [{kind_name.get(r['kind'],'按鈕')}] {'已結束' if r['ended'] else '進行中'} {r['prize']}・參加 {r['n']} 人" for r in rows]
    lines+= [f"定時#{r['id']} 待開始 {r['prize']}・{datetime.fromisoformat(r['start_at']).astimezone(TAIPEI).strftime('%m-%d %H:%M')}" for r in sched]
    lines.append("操作：`/抽獎結束` `/抽獎重抽` `/抽獎取消` `/抽獎延長`（填編號）")
    await interaction.response.send_message("\n".join(lines) if rows or sched else "目前沒有抽獎。",ephemeral=True)

@bot.tree.command(name="抽獎取消", description="取消進行中抽獎或定時抽獎（管理員）")
@app_commands.choices(類型=[app_commands.Choice(name="一般抽獎",value="g"),app_commands.Choice(name="定時抽獎",value="s")])
@app_commands.checks.has_permissions(administrator=True)
async def giveaway_cancel(interaction: discord.Interaction, 編號: int, 類型: app_commands.Choice[str]):
    with db() as conn:
        if 類型.value=="s": cur=conn.execute("UPDATE scheduled_giveaways SET cancelled=1 WHERE id=? AND guild_id=? AND started=0",(編號,interaction.guild.id))
        else: cur=conn.execute("UPDATE giveaways SET ended=1 WHERE id=? AND guild_id=? AND ended=0",(編號,interaction.guild.id))
    await interaction.response.send_message("已取消。" if cur.rowcount else "找不到或已結束。",ephemeral=True)

@bot.tree.command(name="抽獎延長", description="延長進行中抽獎時間（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def giveaway_extend(interaction: discord.Interaction, 編號: int, 分鐘: int):
    with db() as conn:
        row=conn.execute("SELECT * FROM giveaways WHERE id=? AND guild_id=? AND ended=0",(編號,interaction.guild.id)).fetchone()
        if row is None:
            await interaction.response.send_message("找不到進行中的抽獎。",ephemeral=True); return
        new_end=datetime.fromisoformat(row["ends_at"])+timedelta(minutes=分鐘)
        conn.execute("UPDATE giveaways SET ends_at=? WHERE id=?",(new_end.isoformat(),編號))
    await interaction.response.send_message(f"已延長 {分鐘} 分鐘，新開獎時間 <t:{int(new_end.timestamp())}:R>。",ephemeral=True)

async def start_scheduled_giveaway(sched) -> None:
    guild=bot.get_guild(sched["guild_id"])
    if guild is None: return
    channel=guild.get_channel(sched["channel_id"])
    if not isinstance(channel,discord.TextChannel): return
    ends_at=datetime.now(timezone.utc)+timedelta(minutes=sched["duration_minutes"])
    with db() as conn:
        cur=conn.execute("INSERT INTO giveaways(guild_id,channel_id,prize,winners,ends_at,host_id,required_role_id,serial_prize) VALUES(?,?,?,?,?,?,?,?)",
            (sched["guild_id"],sched["channel_id"],sched["prize"],sched["winners"],ends_at.isoformat(),sched["host_id"],sched["required_role_id"],sched["serial_prize"]))
        gid=cur.lastrowid
        conn.execute("UPDATE scheduled_giveaways SET started=1 WHERE id=?",(sched["id"],))
    embed=discord.Embed(title="⏰🎁 定時抽獎開始",description=f"獎品：**{sched['prize']}**\n開獎：<t:{int(ends_at.timestamp())}:R>\n按下方按鈕參加！",color=COLOR)
    view=discord.ui.View(timeout=None)
    view.add_item(discord.ui.Button(label="🎁 參加抽獎",style=discord.ButtonStyle.success,custom_id=f"flame_giveaway:{gid}"))
    msg=await channel.send(embed=embed,view=view)
    with db() as conn: conn.execute("UPDATE giveaways SET message_id=? WHERE id=?",(msg.id,gid))

# ---------------------------------------------------------------- 背景排程
@tasks.loop(minutes=1)
async def background_loop() -> None:
    now_utc = datetime.now(timezone.utc)
    now_tw = now_utc.astimezone(TAIPEI)
    today = now_tw.strftime("%Y-%m-%d")
    hhmm = now_tw.strftime("%H:%M")

    # 定時公告
    with db() as conn:
        announcements = conn.execute(
            "SELECT * FROM announcements WHERE enabled = 1 AND time_hhmm = ?",
            (hhmm,),
        ).fetchall()
    for ann in announcements:
        if ann["last_run_date"] == today:
            continue
        if ann["frequency"] == "weekly" and ann["weekday"] != now_tw.weekday():
            continue
        if ann["frequency"] == "once" and ann["run_date"] != today:
            continue
        guild = bot.get_guild(ann["guild_id"])
        if guild is None or not is_active(ensure_guild(guild.id)):
            continue
        channel = guild.get_channel(ann["channel_id"])
        if isinstance(channel, discord.TextChannel):
            embed = discord.Embed(description=ann["content"], color=COLOR)
            embed.set_footer(text=BRAND)
            if ann["image_url"]:
                embed.set_image(url=ann["image_url"])
            try:
                await channel.send(embed=embed)
            except discord.Forbidden:
                pass
        with db() as conn:
            conn.execute(
                "UPDATE announcements SET last_run_date = ?, enabled = ? WHERE id = ?",
                (today, 0 if ann["frequency"] == "once" else 1, ann["id"]),
            )

    # 定時抽獎開始
    with db() as conn:
        due_sched=conn.execute("SELECT * FROM scheduled_giveaways WHERE started=0 AND cancelled=0 AND start_at<=?",(now_utc.isoformat(),)).fetchall()
    for sched in due_sched:
        if is_active(ensure_guild(sched["guild_id"])):
            await start_scheduled_giveaway(sched)
    if now_tw.minute==0:
        for guild in bot.guilds:
            await update_member_count(guild)
    # 抽獎到期開獎
    with db() as conn:
        due = conn.execute(
            "SELECT * FROM giveaways WHERE ended = 0 AND ends_at <= ?",
            (now_utc.isoformat(),),
        ).fetchall()
    for giveaway in due:
        await finish_giveaway(giveaway)

    # 試用提醒：剩 3 天內、每天晚上 8 點提醒一次；到期通知一次
    if hhmm != "20:00":
        return
    with db() as conn:
        guild_rows = conn.execute(
            "SELECT * FROM guilds WHERE activated = 0"
        ).fetchall()
    for row in guild_rows:
        guild = bot.get_guild(row["guild_id"])
        if guild is None:
            continue
        channel = None
        if row["log_channel_id"]:
            channel = guild.get_channel(row["log_channel_id"])
        if not isinstance(channel, discord.TextChannel):
            channel = guild.system_channel
        if channel is None:
            continue
        if is_active(row):
            if trial_days_left(row) <= 3 and row["trial_reminded_date"] != today:
                await channel.send(
                    f"🔥 火焰 DC 機器人試用還剩約 {trial_days_left(row)} 天。"
                    "開版後就能一直使用，管理員輸入 `/開版啟用`。"
                )
                update_guild(row["guild_id"], trial_reminded_date=today)
        elif not row["expired_notified"]:
            await channel.send(
                "🔥 15 天免費試用已到期，功能已暫停（設定保留 30 天）。"
                "請聯絡火焰出品取得開版碼，再由管理員輸入 `/開版啟用`。"
            )
            update_guild(row["guild_id"], expired_notified=1)


@bot.tree.error
async def on_app_command_error(
    interaction: discord.Interaction, error: app_commands.AppCommandError
) -> None:
    if isinstance(error, app_commands.MissingPermissions):
        text = "這個指令只有管理員能用。"
    else:
        text = f"發生錯誤：{error}"
    if interaction.response.is_done():
        await interaction.followup.send(text, ephemeral=True)
    else:
        await interaction.response.send_message(text, ephemeral=True)


# ---------------------------------------------------------------- 健康檢查
# Render 免費 Web Service 需要綁定 PORT 並回應 HTTP，否則會被判定部署失敗。
# 這裡只回固定狀態，不洩漏金鑰或伺服器資料。
class _HealthHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 - http.server 固定名稱
        if self.path.split("?", 1)[0] not in ("/", "/healthz"):
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b"not found")
            return
        body = json.dumps(
            {"ok": True, "service": "flame-dc-bot", "bot_ready": bot.is_ready()}
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        pass  # 健康檢查很頻繁，不洗版 log


def start_health_server() -> None:
    port = int(os.getenv("PORT", "10000"))
    server = ThreadingHTTPServer(("0.0.0.0", port), _HealthHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    print(f"健康檢查已啟動：http://0.0.0.0:{port}/healthz", flush=True)


if __name__ == "__main__":
    if not TOKEN:
        raise SystemExit(
            "找不到 DISCORD_TOKEN：請複製 .env.example 成 .env 並填入機器人金鑰。"
        )
    init_db()
    start_health_server()
    bot.run(TOKEN)
