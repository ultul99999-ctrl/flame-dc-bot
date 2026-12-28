"""
火焰 DC 機器人（火焰出品）
功能：防詐、迎賓、身分組、定時公告、抽獎、推廣、載點、私人語音房、人數頻道、等級經驗、簽到商店、工單、自動刪廣告髒話、投票、遊戲組隊、開播通知、警告踢人紀錄、開版試用 15 天。

金鑰只從環境變數 / .env 讀取，程式碼裡不要寫真金鑰。
"""

from __future__ import annotations

import hashlib
import hmac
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
# 序號方案：月費 30 天 NT$199、季費 90 天 NT$499、年費 365 天 NT$1,699、買斷 NT$2,999（永久）
PLANS = {
    "monthly":   {"label": "月費", "days": 30,   "price": 199,  "prefix": "FLAME-M"},
    "quarterly": {"label": "季費", "days": 90,   "price": 499,  "prefix": "FLAME-Q"},
    "yearly":    {"label": "年費", "days": 365,  "price": 1699, "prefix": "FLAME-Y"},
    "lifetime":  {"label": "買斷", "days": None, "price": 2999, "prefix": "FLAME-L"},
}
PLAN_ALIASES = {
    "monthly": "monthly", "month": "monthly", "月費": "monthly", "月": "monthly",
    "quarterly": "quarterly", "quarter": "quarterly", "季費": "quarterly", "季": "quarterly",
    "yearly": "yearly", "year": "yearly", "annual": "yearly", "年費": "yearly", "年": "yearly",
    "lifetime": "lifetime", "buyout": "lifetime", "permanent": "lifetime", "買斷": "lifetime", "永久": "lifetime",
}
PRICE_TEXT = "月費 NT$199／30天、季費 NT$499／90天、年費 NT$1,699／365天、買斷 NT$2,999（永久）"

def normalize_plan(plan) -> str:
    key = str(plan or "lifetime").strip().lower()
    if key not in PLAN_ALIASES:
        raise ValueError(f"未知方案：{plan}（可用 monthly/quarterly/yearly/lifetime）")
    return PLAN_ALIASES[key]
BRAND = "火焰出品"
COLOR = discord.Color.from_rgb(0xE8, 0x6B, 0x1E)  # 火焰橘

TOKEN = os.getenv("DISCORD_TOKEN", "").strip()
ADMIN_API_KEY = os.getenv("ADMIN_API_KEY", "").strip() or os.getenv("ACTIVATION_CODE", "").strip()  # 管理金鑰（舊名相容），只保護序號API，不再是共用開版碼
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
                expired_notified INTEGER NOT NULL DEFAULT 0,
                plan TEXT,
                paid_until TEXT
            );
            CREATE TABLE IF NOT EXISTS activation_serials (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                code_hash TEXT NOT NULL UNIQUE,
                code_hint TEXT NOT NULL,
                note TEXT,
                created_at TEXT NOT NULL,
                used_guild_id INTEGER,
                used_at TEXT,
                revoked INTEGER NOT NULL DEFAULT 0,
                plan TEXT NOT NULL DEFAULT 'lifetime',
                days INTEGER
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
            CREATE TABLE IF NOT EXISTS user_levels (
                guild_id INTEGER NOT NULL, user_id INTEGER NOT NULL, xp INTEGER NOT NULL DEFAULT 0,
                last_xp_at TEXT, PRIMARY KEY(guild_id,user_id));
            CREATE TABLE IF NOT EXISTS level_roles (
                guild_id INTEGER NOT NULL, level INTEGER NOT NULL, role_id INTEGER NOT NULL,
                PRIMARY KEY(guild_id,level));
            CREATE TABLE IF NOT EXISTS user_wallets (
                guild_id INTEGER NOT NULL, user_id INTEGER NOT NULL, coins INTEGER NOT NULL DEFAULT 0,
                last_checkin TEXT, streak INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(guild_id,user_id));
            CREATE TABLE IF NOT EXISTS shop_items (
                id INTEGER PRIMARY KEY AUTOINCREMENT, guild_id INTEGER NOT NULL, name TEXT NOT NULL,
                price INTEGER NOT NULL, description TEXT NOT NULL DEFAULT '', role_id INTEGER,
                enabled INTEGER NOT NULL DEFAULT 1);
            CREATE TABLE IF NOT EXISTS shop_purchases (
                id INTEGER PRIMARY KEY AUTOINCREMENT, guild_id INTEGER NOT NULL, user_id INTEGER NOT NULL,
                item_id INTEGER NOT NULL, price INTEGER NOT NULL, created_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS tickets (
                channel_id INTEGER PRIMARY KEY, guild_id INTEGER NOT NULL, user_id INTEGER NOT NULL,
                closed INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS bad_words (
                guild_id INTEGER NOT NULL, word TEXT NOT NULL, PRIMARY KEY(guild_id,word));
            CREATE TABLE IF NOT EXISTS polls (
                id INTEGER PRIMARY KEY AUTOINCREMENT, guild_id INTEGER NOT NULL, channel_id INTEGER NOT NULL,
                message_id INTEGER, question TEXT NOT NULL, options TEXT NOT NULL, ends_at TEXT,
                ended INTEGER NOT NULL DEFAULT 0, creator_id INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS poll_votes (
                poll_id INTEGER NOT NULL, user_id INTEGER NOT NULL, choice INTEGER NOT NULL,
                PRIMARY KEY(poll_id,user_id));
            CREATE TABLE IF NOT EXISTS parties (
                id INTEGER PRIMARY KEY AUTOINCREMENT, guild_id INTEGER NOT NULL, channel_id INTEGER NOT NULL,
                message_id INTEGER, game TEXT NOT NULL, need INTEGER NOT NULL, note TEXT NOT NULL DEFAULT '',
                host_id INTEGER NOT NULL, ended INTEGER NOT NULL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS party_members (
                party_id INTEGER NOT NULL, user_id INTEGER NOT NULL, PRIMARY KEY(party_id,user_id));
            CREATE TABLE IF NOT EXISTS stream_subs (
                id INTEGER PRIMARY KEY AUTOINCREMENT, guild_id INTEGER NOT NULL, platform TEXT NOT NULL,
                account TEXT NOT NULL, notify_channel_id INTEGER NOT NULL, last_id TEXT,
                enabled INTEGER NOT NULL DEFAULT 1, UNIQUE(guild_id,platform,account));
            CREATE TABLE IF NOT EXISTS mod_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT, guild_id INTEGER NOT NULL, user_id INTEGER NOT NULL,
                moderator_id INTEGER NOT NULL, action TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL);
            """
        )
        # 舊資料庫升級：補新欄位（已存在就跳過）
        def add_col(table,col,decl):
            cols=[r[1] for r in conn.execute(f"PRAGMA table_info({table})")]
            if col not in cols: conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {decl}")
        for col,decl in [("member_count_channel_id","INTEGER"),("member_count_template","TEXT"),
                         ("voice_lobby_id","INTEGER"),("voice_category_id","INTEGER"),
                         ("level_enabled","INTEGER NOT NULL DEFAULT 1"),
                         ("automod_enabled","INTEGER NOT NULL DEFAULT 1"),
                         ("ticket_category_id","INTEGER"),("ticket_staff_role_id","INTEGER")]:
            add_col("guilds",col,decl)
        for col,decl in [("plan","TEXT"),("paid_until","TEXT")]:
            add_col("guilds",col,decl)
        for col,decl in [("plan","TEXT NOT NULL DEFAULT 'lifetime'"),("days","INTEGER")]:
            add_col("activation_serials",col,decl)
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



# ---------------------------------------------------------------- 一人一組序號
def _serial_hash(code: str) -> str:
    return hashlib.sha256(code.strip().upper().encode()).hexdigest()

def generate_serials(count: int = 1, note: str = "", plan: str = "lifetime") -> list[str]:
    plan = normalize_plan(plan)
    info = PLANS[plan]
    count=max(1,min(int(count),100)); codes=[]
    alphabet="ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    with db() as conn:
        while len(codes)<count:
            raw="".join(secrets.choice(alphabet) for _ in range(16))
            code=info["prefix"]+"-"+"-".join(raw[i:i+4] for i in range(0,16,4))
            try:
                conn.execute("INSERT INTO activation_serials(code_hash,code_hint,note,created_at,plan,days) VALUES(?,?,?,?,?,?)",
                    (_serial_hash(code),code[-4:],note[:200],datetime.now(timezone.utc).isoformat(),plan,info["days"]))
                codes.append(code)
            except sqlite3.IntegrityError:
                continue
    return codes

def redeem_serial(code: str, guild_id: int) -> dict:
    """兌換序號：月/季/年從目前到期日往後累加（未到期續費不吃掉剩餘天數，
    試用中兌換從試用到期日起算）；買斷永久。回傳 dict(status, plan, days, paid_until)。
    原子更新避免同一組被兩伺服器用。舊序號（無 plan）視為買斷。"""
    now = datetime.now(timezone.utc)
    with db() as conn:
        row=conn.execute("SELECT * FROM activation_serials WHERE code_hash=?",(_serial_hash(code),)).fetchone()
        if row is None: return {"status":"notfound"}
        if row["revoked"]: return {"status":"revoked"}
        if row["used_guild_id"] is not None: return {"status":"used"}
        plan = normalize_plan(row["plan"] or "lifetime")
        days = row["days"] if row["days"] is not None else PLANS[plan]["days"]
        cur=conn.execute("UPDATE activation_serials SET used_guild_id=?,used_at=? WHERE id=? AND used_guild_id IS NULL AND revoked=0",
            (guild_id,now.isoformat(),row["id"]))
        if cur.rowcount!=1: return {"status":"used"}
        grow=conn.execute("SELECT * FROM guilds WHERE guild_id=?",(guild_id,)).fetchone()
        if grow is None:
            conn.execute("INSERT INTO guilds (guild_id, trial_start) VALUES (?, ?)",(guild_id,now.isoformat()))
            grow=conn.execute("SELECT * FROM guilds WHERE guild_id=?",(guild_id,)).fetchone()
        if plan=="lifetime" or days is None:
            conn.execute("UPDATE guilds SET activated=1, plan='lifetime', paid_until=NULL, expired_notified=0 WHERE guild_id=?",(guild_id,))
            return {"status":"ok","plan":plan,"days":None,"paid_until":None}
        # 累加起點：目前付費到期日 / 試用到期日 / 現在，取最晚者
        base=now
        if grow["paid_until"]:
            base=max(base,datetime.fromisoformat(grow["paid_until"]))
        trial_end=datetime.fromisoformat(grow["trial_start"])+timedelta(days=TRIAL_DAYS)
        if not grow["activated"]:
            base=max(base,trial_end)
        paid_until=base+timedelta(days=int(days))
        conn.execute("UPDATE guilds SET activated=1, plan=?, paid_until=?, expired_notified=0 WHERE guild_id=?",
            (plan,paid_until.isoformat(),guild_id))
        return {"status":"ok","plan":plan,"days":int(days),"paid_until":paid_until.isoformat()}

def list_serials(limit: int = 100) -> list[dict]:
    with db() as conn:
        rows=conn.execute("SELECT id,code_hint,note,created_at,used_guild_id,used_at,revoked,plan,days FROM activation_serials ORDER BY id DESC LIMIT ?",(max(1,min(limit,500)),)).fetchall()
    out=[]
    for r in rows:
        d=dict(r); plan=normalize_plan(d.get("plan") or "lifetime")
        d["plan"]=plan; d["plan_label"]=PLANS[plan]["label"]; d["price"]=PLANS[plan]["price"]
        if d.get("days") is None: d["days"]=PLANS[plan]["days"]
        out.append(d)
    return out

def revoke_serial(serial_id: int) -> bool:
    with db() as conn:
        cur=conn.execute("UPDATE activation_serials SET revoked=1 WHERE id=? AND used_guild_id IS NULL",(serial_id,))
    return cur.rowcount==1

# ---------------------------------------------------------------- 試用 / 付費到期
def trial_expiry(row: sqlite3.Row) -> datetime:
    start = datetime.fromisoformat(row["trial_start"])
    return start + timedelta(days=TRIAL_DAYS)

def paid_expiry(row) -> datetime | None:
    """付費到期時間；買斷或未付費回 None。"""
    try:
        v=row["paid_until"]
    except Exception:
        v=None
    return datetime.fromisoformat(v) if v else None

def is_lifetime(row) -> bool:
    # 已啟用且沒有付費到期日 = 買斷（含舊版開版序號）
    return bool(row["activated"]) and paid_expiry(row) is None

def effective_expiry(row) -> datetime | None:
    """目前可用到何時；買斷回 None。付費中以 paid_until 為準，否則試用到期日。"""
    if is_lifetime(row):
        return None
    pe=paid_expiry(row)
    if row["activated"] and pe is not None:
        return pe
    return trial_expiry(row)

def is_active(row: sqlite3.Row) -> bool:
    """買斷、付費未到期，或還在 15 天試用期內，就能用全部功能。到期自動停用。"""
    exp=effective_expiry(row)
    return exp is None or datetime.now(timezone.utc) < exp

def days_left_until(exp: datetime | None) -> int:
    if exp is None: return 0
    left=exp-datetime.now(timezone.utc)
    return max(0, left.days + (1 if left.seconds>0 else 0))

def trial_days_left(row: sqlite3.Row) -> int:
    return days_left_until(effective_expiry(row))

async def require_active(interaction: discord.Interaction) -> bool:
    """試用/付費到期時擋下功能，並告訴管理員怎麼續費。"""
    if interaction.guild is None:
        await interaction.response.send_message("這個指令只能在伺服器裡用。", ephemeral=True)
        return False
    row = ensure_guild(interaction.guild.id)
    if is_active(row):
        return True
    await interaction.response.send_message(
        "🔥 使用期限已到期，功能已暫停。\n"
        f"續費方案：{PRICE_TEXT}。\n"
        "請聯絡火焰出品取得序號，再由管理員輸入 `/開版啟用`，輸入後立刻恢復。\n"
        "設定會保留，續費後不用重設。",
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


def _format_taipei(dt: datetime) -> str:
    return dt.astimezone(TAIPEI).strftime("%Y年%m月%d日 %H:%M")


def build_owner_welcome_message(
    guild_name: str, owner_mention: str, bot_role_name: str, row
) -> str:
    """機器人被邀請進伺服器時，私訊服主的歡迎與設定說明。"""
    safe_guild = discord.utils.escape_markdown(str(guild_name))
    safe_role = discord.utils.escape_markdown(str(bot_role_name))
    if is_lifetime(row):
        status = "這個伺服器已是買斷永久啟用，不用到期續費。"
    elif row["activated"] and paid_expiry(row) is not None and is_active(row):
        status = (
            f"目前方案可用到 {_format_taipei(paid_expiry(row))}（台灣時間）。"
            "到期前輸入新序號可往後累加，不會吃掉剩餘天數。"
        )
    elif is_active(row):
        status = (
            f"你可以免費試用 15 天，到期時間是 {_format_taipei(trial_expiry(row))}（台灣時間）。"
            "到期前可用 `/試用狀態` 查看剩餘時間；要繼續使用，請取得序號後由管理員輸入 `/開版啟用`。"
            "到期後功能會暫停、設定會保留，續費後不用重設。"
        )
    else:
        status = (
            "這個伺服器的試用／付費期限已到期，功能目前暫停、設定仍保留。"
            "取得序號後由管理員輸入 `/開版啟用`，就能立刻恢復。"
        )
    return (
        f"👋 {owner_mention} 歡迎邀請火焰 DC 機器人加入「{safe_guild}」！\n"
        f"{status}\n"
        f"方案：{PRICE_TEXT}。\n\n"
        "🔧 開始使用前請先做一個設定：\n"
        f"到「伺服器設定 → 身分組」，把「{safe_role}」拖到管理員身分組下方、"
        "其他要管理的身分組上方。\n"
        "Discord 不允許機器人自己移動身分組，這一步要服主或管理員手動拖曳；"
        "沒有調整的話，迎賓自動身分組與身分組領取會無法發放。\n\n"
        "設定好後請輸入 `/機器人檢查` 確認權限與身分組位置；"
        "所有設定指令只有具備「管理伺服器」權限的成員看得到。\n"
        "也可以輸入 `/說明` 看全部指令、`/試用狀態` 看到期日。"
    )


async def send_owner_welcome_dm(guild: discord.Guild, row) -> bool:
    """私訊服主歡迎訊息；服主關閉陌生私訊等情況回 False，讓頻道訊息補提醒。"""
    owner = guild.owner
    if owner is None:
        try:
            owner = await guild.fetch_member(guild.owner_id)
        except discord.HTTPException:
            try:
                owner = await bot.fetch_user(guild.owner_id)
            except discord.HTTPException:
                owner = None
    if owner is None or owner.bot:
        print(f"服主歡迎私訊未送出（找不到服主）：guild={guild.id}", flush=True)
        return False
    role_name = "火焰DC機器人"
    if guild.me is not None and guild.me.top_role is not None:
        role_name = guild.me.top_role.name
    elif bot.user is not None:
        role_name = bot.user.name
    try:
        await owner.send(
            build_owner_welcome_message(guild.name, owner.mention, role_name, row)
        )
    except discord.HTTPException:
        print(f"服主歡迎私訊未送出（可能關閉陌生私訊）：guild={guild.id}", flush=True)
        return False
    print(f"服主歡迎私訊已送出：guild={guild.id}", flush=True)
    return True


@bot.event
async def on_guild_join(guild: discord.Guild) -> None:
    row = ensure_guild(guild.id)
    dm_sent = await send_owner_welcome_dm(guild, row)
    channel = guild.system_channel
    if channel and guild.me and channel.permissions_for(guild.me).send_messages:
        if is_lifetime(row):
            status = "這個伺服器已是買斷永久啟用。"
        elif is_active(row):
            expiry = _format_taipei(effective_expiry(row))
            status = f"可用到 {expiry}（台灣時間）。之後{PRICE_TEXT}。"
        else:
            status = f"使用期限已到期，功能暫停。續費：{PRICE_TEXT}。"
        fallback = ""
        if not dm_sent:
            fallback = (
                f"\n<@{guild.owner_id}> 歡迎私訊沒送出（可能關閉陌生私訊），"
                "請先到「伺服器設定 → 身分組」把機器人身分組拖到管理員下方、"
                "其他要管理的身分組上方，再輸入 `/機器人檢查` 確認。"
            )
        try:
            await channel.send(
                f"🔥 感謝邀請火焰 DC 機器人（{BRAND}）！\n"
                f"{status}\n"
                "管理員先輸入 `/說明` 看指令，再設定迎賓頻道與紀錄頻道。"
                f"{fallback}"
            )
        except discord.HTTPException:
            print(f"加入伺服器頻道歡迎訊息未送出：guild={guild.id}", flush=True)



# ---------------------------------------------------------------- 等級 / 金幣 / 管理紀錄 helpers
DEFAULT_BAD_WORDS=("幹你娘","操你媽","fuck you","傻逼")
AD_KEYWORDS=("兼職賺錢","在家賺錢","加line領","加賴領","私訊領獎","免費領取","投資穩賺","代刷","賣號")
INVITE_RE=re.compile(r"(discord\.gg|discord\.com/invite)/[A-Za-z0-9-]+",re.I)

def level_of(xp:int)->int:
    import math; return int(math.sqrt(max(0,xp)/100))
def xp_for_level(level:int)->int: return 100*level*level

def log_mod(guild_id,user_id,moderator_id,action,reason=""):
    with db() as conn:
        conn.execute("INSERT INTO mod_logs(guild_id,user_id,moderator_id,action,reason,created_at) VALUES(?,?,?,?,?,?)",
            (guild_id,user_id,moderator_id,action,reason[:500],datetime.now(timezone.utc).isoformat()))

def automod_reason(message)->str|None:
    text=message.content or ""; low=text.lower()
    with db() as conn:
        words=[r["word"] for r in conn.execute("SELECT word FROM bad_words WHERE guild_id=?",(message.guild.id,))]
    for w in list(DEFAULT_BAD_WORDS)+words:
        if w and w.lower() in low: return f"髒話過濾：{w}"
    if INVITE_RE.search(text): return "自動刪廣告：未經許可的 Discord 邀請連結"
    if URL_RE.search(text) and any(k in low for k in AD_KEYWORDS): return "自動刪廣告：廣告關鍵字＋連結"
    # 大量重複字元洗版
    if len(text)>=30 and len(set(text.replace(" ","")) )<=3: return "自動管理：重複洗版"
    return None

async def grant_xp(message)->None:
    row=ensure_guild(message.guild.id)
    if not row["level_enabled"]: return
    now=datetime.now(timezone.utc)
    with db() as conn:
        r=conn.execute("SELECT * FROM user_levels WHERE guild_id=? AND user_id=?",(message.guild.id,message.author.id)).fetchone()
        if r and r["last_xp_at"]:
            try:
                if (now-datetime.fromisoformat(r["last_xp_at"])).total_seconds()<60: return
            except ValueError: pass
        old_xp=r["xp"] if r else 0; new_xp=old_xp+random.randint(15,25)
        conn.execute("INSERT INTO user_levels(guild_id,user_id,xp,last_xp_at) VALUES(?,?,?,?) ON CONFLICT(guild_id,user_id) DO UPDATE SET xp=excluded.xp,last_xp_at=excluded.last_xp_at",
            (message.guild.id,message.author.id,new_xp,now.isoformat()))
        roles=conn.execute("SELECT * FROM level_roles WHERE guild_id=? AND level<=? ORDER BY level",(message.guild.id,level_of(new_xp))).fetchall()
    old_lv,new_lv=level_of(old_xp),level_of(new_xp)
    if new_lv>old_lv and isinstance(message.author,discord.Member):
        gained=[]
        for lr in roles:
            role=message.guild.get_role(lr["role_id"])
            if role and role not in message.author.roles:
                try: await message.author.add_roles(role,reason=f"等級達到 Lv.{lr['level']}"); gained.append(role.name)
                except discord.Forbidden: pass
        try:
            msg=await message.channel.send(f"🎉 {message.author.mention} 升級到 **Lv.{new_lv}**！"+(f" 獲得身分組：{'、'.join(gained)}" if gained else ""))
            await msg.delete(delay=15)
        except discord.HTTPException: pass

def wallet_row(guild_id,user_id):
    with db() as conn:
        conn.execute("INSERT OR IGNORE INTO user_wallets(guild_id,user_id) VALUES(?,?)",(guild_id,user_id))
        return conn.execute("SELECT * FROM user_wallets WHERE guild_id=? AND user_id=?",(guild_id,user_id)).fetchone()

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
    if not is_active(row):
        return
    member = message.author
    is_mod = isinstance(member, discord.Member) and (
        member.guild_permissions.administrator
        or member.guild_permissions.manage_messages
    )
    reason = None
    if not is_mod:
        if row["automod_enabled"]:
            reason = automod_reason(message)
        if reason is None and row["antiphish"]:
            reason = local_phishing_reason(message.content)
            if reason is None:
                for url in URL_RE.findall(message.content):
                    if not is_whitelisted(domain_of(url)):
                        reason = await urlhaus_reason(url)
                        if reason:
                            break
    if reason is None:
        await grant_xp(message)
        return

    try:
        await message.delete()
    except discord.Forbidden:
        return  # 機器人權限不足或身分組位置太低

    key = (message.guild.id, message.author.id)
    violation_counts[key] = violation_counts.get(key, 0) + 1
    count = violation_counts[key]

    warn = await message.channel.send(
        f"🛡️ {message.author.mention} 你的訊息已自動刪除：{reason}。（第 {count} 次）"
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
            log_mod(message.guild.id,message.author.id,bot.user.id if bot.user else 0,"自動刪除",reason)
            embed = discord.Embed(title="🛡️ 自動管理攔截", color=COLOR)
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
    elif custom_id.startswith("flame_ticket:"):
        if not await require_active(interaction): return
        guild=interaction.guild; row=ensure_guild(guild.id)
        with db() as conn:
            old=conn.execute("SELECT * FROM tickets WHERE guild_id=? AND user_id=? AND closed=0",(guild.id,interaction.user.id)).fetchone()
        if old and guild.get_channel(old["channel_id"]):
            await interaction.response.send_message(f"你已有工單：<#{old['channel_id']}>",ephemeral=True); return
        overwrites={guild.default_role:discord.PermissionOverwrite(view_channel=False),
            interaction.user:discord.PermissionOverwrite(view_channel=True,send_messages=True),
            guild.me:discord.PermissionOverwrite(view_channel=True,send_messages=True,manage_channels=True)}
        if row["ticket_staff_role_id"]:
            staff=guild.get_role(row["ticket_staff_role_id"])
            if staff: overwrites[staff]=discord.PermissionOverwrite(view_channel=True,send_messages=True)
        category=guild.get_channel(row["ticket_category_id"]) if row["ticket_category_id"] else None
        try:
            ch=await guild.create_text_channel(f"工單-{interaction.user.name}"[:90],category=category if isinstance(category,discord.CategoryChannel) else None,overwrites=overwrites,reason="火焰DC工單")
        except discord.Forbidden:
            await interaction.response.send_message("機器人缺管理頻道權限，開不了工單。",ephemeral=True); return
        with db() as conn:
            conn.execute("INSERT OR REPLACE INTO tickets(channel_id,guild_id,user_id,closed,created_at) VALUES(?,?,?,0,?)",(ch.id,guild.id,interaction.user.id,datetime.now(timezone.utc).isoformat()))
        await ch.send(f"🎫 {interaction.user.mention} 工單已開啟，請說明問題。處理完管理員輸入 `/工單關閉`。")
        await interaction.response.send_message(f"工單已開啟：{ch.mention}",ephemeral=True)
    elif custom_id.startswith("flame_poll:"):
        if not await require_active(interaction): return
        _,pid,idx=custom_id.split(":"); pid=int(pid); idx=int(idx)
        with db() as conn:
            poll=conn.execute("SELECT * FROM polls WHERE id=? AND guild_id=?",(pid,interaction.guild.id)).fetchone()
            if poll is None or poll["ended"]:
                await interaction.response.send_message("這場投票已結束。",ephemeral=True); return
            conn.execute("INSERT INTO poll_votes(poll_id,user_id,choice) VALUES(?,?,?) ON CONFLICT(poll_id,user_id) DO UPDATE SET choice=excluded.choice",(pid,interaction.user.id,idx))
        await refresh_poll_message(pid)
        await interaction.response.send_message("🗳️ 已投票，可再按其他選項改票。",ephemeral=True)
    elif custom_id.startswith("flame_party:"):
        if not await require_active(interaction): return
        _,pid,act=custom_id.split(":"); pid=int(pid)
        with db() as conn:
            party=conn.execute("SELECT * FROM parties WHERE id=? AND guild_id=?",(pid,interaction.guild.id)).fetchone()
            if party is None or party["ended"]:
                await interaction.response.send_message("這團已結束。",ephemeral=True); return
            if act=="join":
                cnt=conn.execute("SELECT COUNT(*) c FROM party_members WHERE party_id=?",(pid,)).fetchone()["c"]
                already=conn.execute("SELECT 1 FROM party_members WHERE party_id=? AND user_id=?",(pid,interaction.user.id)).fetchone()
                if not already and cnt>=party["need"]:
                    await interaction.response.send_message("這團已滿員。",ephemeral=True); return
                conn.execute("INSERT OR IGNORE INTO party_members(party_id,user_id) VALUES(?,?)",(pid,interaction.user.id))
                text="🎮 已加入組隊！"
            else:
                conn.execute("DELETE FROM party_members WHERE party_id=? AND user_id=?",(pid,interaction.user.id)); text="已退出組隊。"
        await refresh_party_message(pid)
        await interaction.response.send_message(text,ephemeral=True)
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
        "`/私人語音設定` `/語音房鎖定` `/語音房改名` `/人數頻道設定` `/機器人檢查`\n"
        "`/等級身分組設定` `/工單設定` `/工單面板` `/自動管理開關` `/髒話新增`\n"
        "`/商店新增` `/開播通知設定` `/警告` `/踢出` `/警告紀錄`\n\n"
        "**成員常用**\n"
        "`/等級查詢` `/等級排行` `/簽到` `/錢包` `/商店列表` `/商店購買`\n"
        "`/投票開始` `/組隊開團`\n\n"
        "**試用與開版**\n"
        "`/試用狀態` 看到期日；`/開版啟用` 輸入序號續費（月費199/季費499/年費1699/買斷2999）\n\n"
        "防詐會自動刪除釣魚連結，管理員不受影響。"
    )
    embed.set_footer(text=BRAND)
    await interaction.response.send_message(embed=embed, ephemeral=True)


@bot.tree.command(name="試用狀態", description="查看到期日與方案狀態")
async def trial_status(interaction: discord.Interaction) -> None:
    if interaction.guild is None:
        await interaction.response.send_message("只能在伺服器裡用。", ephemeral=True)
        return
    row = ensure_guild(interaction.guild.id)
    if is_lifetime(row):
        text = "✅ 買斷版，可一直使用全部功能，沒有到期日。"
    elif row["activated"] and paid_expiry(row) is not None:
        exp = paid_expiry(row).astimezone(TAIPEI).strftime("%Y-%m-%d %H:%M")
        label = PLANS[normalize_plan(row["plan"] or "lifetime")]["label"] if row["plan"] else "付費"
        if is_active(row):
            text = f"✅ {label}使用中，還剩約 {trial_days_left(row)} 天（到期日 {exp}）。\n到期前輸入新序號可往後累加，不會吃掉剩餘天數。"
        else:
            text = f"⏰ {label}已到期（到期日 {exp}），功能暫停。\n續費：{PRICE_TEXT}，取得序號後輸入 `/開版啟用`。"
    elif is_active(row):
        expiry = trial_expiry(row).astimezone(TAIPEI).strftime("%Y-%m-%d %H:%M")
        text = f"🆓 免費試用中，還剩約 {trial_days_left(row)} 天（到期日 {expiry}）。\n之後{PRICE_TEXT}，管理員輸入 `/開版啟用`。"
    else:
        text = f"⏰ 試用已到期，功能暫停。\n續費：{PRICE_TEXT}，取得序號後輸入 `/開版啟用`。"
    await interaction.response.send_message(text, ephemeral=True)


@bot.tree.command(name="開版啟用", description="輸入序號啟用或續費（管理員）")
@app_commands.describe(開版碼="月費/季費/年費/買斷序號")
@app_commands.checks.has_permissions(administrator=True)
async def activate(interaction: discord.Interaction, 開版碼: str) -> None:
    if interaction.guild is None:
        await interaction.response.send_message("只能在伺服器裡用。", ephemeral=True)
        return
    result = redeem_serial(開版碼, interaction.guild.id)
    if result["status"] != "ok":
        msg = {"used":"這組序號已經被使用過了，一組只能開一個伺服器。","revoked":"這組序號已作廢，請聯絡火焰出品。","notfound":"序號不正確，請檢查有沒有打錯。"}[result["status"]]
        await interaction.response.send_message(msg, ephemeral=True)
        return
    label = PLANS[result["plan"]]["label"]
    if result["paid_until"] is None:
        text = "🎉 買斷啟用成功！這個伺服器可一直使用火焰 DC 機器人全部功能，沒有到期日。"
    else:
        exp = datetime.fromisoformat(result["paid_until"]).astimezone(TAIPEI).strftime("%Y-%m-%d %H:%M")
        text = f"🎉 {label}啟用成功（+{result['days']}天）！到期日 {exp}，可用 `/試用狀態` 查看。到期前輸入新序號可往後累加。"
    await interaction.response.send_message(text)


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

# ---------------------------------------------------------------- 新增8功能指令
def _poll_embed(poll):
    options=json.loads(poll["options"])
    with db() as conn:
        counts=[conn.execute("SELECT COUNT(*) c FROM poll_votes WHERE poll_id=? AND choice=?",(poll["id"],i)).fetchone()["c"] for i in range(len(options))]
    total=sum(counts)
    lines=[]
    for i,(opt,c) in enumerate(zip(options,counts)):
        pct=int(c*100/total) if total else 0
        lines.append(f"{i+1}. **{opt}** — {c} 票（{pct}%）")
    e=discord.Embed(title="🗳️ "+poll["question"],description="\n".join(lines)+f"\n\n共 {total} 人投票"+("（已結束）" if poll["ended"] else "，按按鈕投票、可改票"),color=COLOR)
    e.set_footer(text=BRAND); return e

async def refresh_poll_message(pid):
    with db() as conn: poll=conn.execute("SELECT * FROM polls WHERE id=?",(pid,)).fetchone()
    if not poll or not poll["message_id"]: return
    guild=bot.get_guild(poll["guild_id"])
    ch=guild.get_channel(poll["channel_id"]) if guild else None
    if not isinstance(ch,discord.TextChannel): return
    try:
        msg=await ch.fetch_message(poll["message_id"])
        await msg.edit(embed=_poll_embed(poll),view=None) if poll["ended"] else await msg.edit(embed=_poll_embed(poll))
    except discord.HTTPException: pass

def _party_embed(party):
    with db() as conn:
        members=[r["user_id"] for r in conn.execute("SELECT user_id FROM party_members WHERE party_id=?",(party["id"],))]
    lines=[f"遊戲：**{party['game']}**",f"人數：{len(members)}/{party['need']}"]
    if party["note"]: lines.append(party["note"])
    lines.append("成員："+"、".join(f"<@{u}>" for u in members) if members else "成員：還沒人")
    if party["ended"]: lines.append("（已結束）")
    elif len(members)>=party["need"]: lines.append("✅ 已滿員！")
    e=discord.Embed(title=f"🎮 組隊 #{party['id']}",description="\n".join(lines),color=COLOR); e.set_footer(text=BRAND); return e

async def refresh_party_message(pid):
    with db() as conn: party=conn.execute("SELECT * FROM parties WHERE id=?",(pid,)).fetchone()
    if not party or not party["message_id"]: return
    guild=bot.get_guild(party["guild_id"]); ch=guild.get_channel(party["channel_id"]) if guild else None
    if not isinstance(ch,discord.TextChannel): return
    try:
        msg=await ch.fetch_message(party["message_id"]); await msg.edit(embed=_party_embed(party))
    except discord.HTTPException: pass

# 1 等級
@bot.tree.command(name="等級查詢",description="看自己或成員的等級與經驗")
async def level_query(interaction:discord.Interaction,成員:discord.Member|None=None):
    if not await require_active(interaction): return
    target=成員 or interaction.user
    with db() as conn: r=conn.execute("SELECT xp FROM user_levels WHERE guild_id=? AND user_id=?",(interaction.guild.id,target.id)).fetchone()
    xp=r["xp"] if r else 0; lv=level_of(xp)
    await interaction.response.send_message(f"⭐ {target.mention} Lv.{lv}，經驗 {xp}，下一級還差 {xp_for_level(lv+1)-xp}。聊天每分鐘可得 15–25 經驗。",ephemeral=True)

@bot.tree.command(name="等級排行",description="伺服器等級前10名")
async def level_rank(interaction:discord.Interaction):
    if not await require_active(interaction): return
    with db() as conn: rows=conn.execute("SELECT * FROM user_levels WHERE guild_id=? ORDER BY xp DESC LIMIT 10",(interaction.guild.id,)).fetchall()
    text="\n".join(f"{i+1}. <@{r['user_id']}> Lv.{level_of(r['xp'])}（{r['xp']} 經驗）" for i,r in enumerate(rows)) or "還沒有人有經驗，多聊天吧！"
    await interaction.response.send_message("🏆 **等級排行**\n"+text,ephemeral=True)

@bot.tree.command(name="等級身分組設定",description="達到指定等級自動給身分組（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def level_role_set(interaction:discord.Interaction,等級:int,身分組:discord.Role):
    if not await require_active(interaction): return
    if not 1<=等級<=100: await interaction.response.send_message("等級請填 1–100。",ephemeral=True); return
    with db() as conn: conn.execute("INSERT INTO level_roles(guild_id,level,role_id) VALUES(?,?,?) ON CONFLICT(guild_id,level) DO UPDATE SET role_id=excluded.role_id",(interaction.guild.id,等級,身分組.id))
    await interaction.response.send_message(f"✅ Lv.{等級} 自動給身分組「{身分組.name}」。記得把機器人身分組拖到它上方。",ephemeral=True)

@bot.tree.command(name="等級開關",description="開啟或關閉聊天等級經驗（管理員）")
@app_commands.checks.has_permissions(administrator=True)
@app_commands.choices(動作=[app_commands.Choice(name="開啟",value=1),app_commands.Choice(name="關閉",value=0)])
async def level_toggle(interaction:discord.Interaction,動作:app_commands.Choice[int]):
    update_guild(interaction.guild.id,level_enabled=動作.value)
    await interaction.response.send_message(f"等級經驗已{動作.name}。",ephemeral=True)

# 2 簽到商店
@bot.tree.command(name="簽到",description="每日簽到領火焰幣，連續簽到獎勵更多")
async def checkin(interaction:discord.Interaction):
    if not await require_active(interaction): return
    today=datetime.now(TAIPEI).strftime("%Y-%m-%d"); yesterday=(datetime.now(TAIPEI)-timedelta(days=1)).strftime("%Y-%m-%d")
    w=wallet_row(interaction.guild.id,interaction.user.id)
    if w["last_checkin"]==today:
        await interaction.response.send_message(f"今天已簽到，餘額 {w['coins']} 火焰幣。明天再來！",ephemeral=True); return
    streak=w["streak"]+1 if w["last_checkin"]==yesterday else 1
    reward=50+min(streak-1,10)*5
    with db() as conn: conn.execute("UPDATE user_wallets SET coins=coins+?,last_checkin=?,streak=? WHERE guild_id=? AND user_id=?",(reward,today,streak,interaction.guild.id,interaction.user.id))
    await interaction.response.send_message(f"🪙 簽到成功！連續 {streak} 天，領 {reward} 火焰幣，餘額 {w['coins']+reward}。",ephemeral=True)

@bot.tree.command(name="錢包",description="看火焰幣餘額與連續簽到")
async def wallet_cmd(interaction:discord.Interaction):
    if not await require_active(interaction): return
    w=wallet_row(interaction.guild.id,interaction.user.id)
    await interaction.response.send_message(f"👛 餘額 {w['coins']} 火焰幣，連續簽到 {w['streak']} 天。用 `/簽到` 領幣、`/商店列表` 換獎品。",ephemeral=True)

@bot.tree.command(name="商店列表",description="看火焰幣商店商品")
async def shop_list(interaction:discord.Interaction):
    if not await require_active(interaction): return
    with db() as conn: rows=conn.execute("SELECT * FROM shop_items WHERE guild_id=? AND enabled=1 ORDER BY id",(interaction.guild.id,)).fetchall()
    text="\n".join(f"#{r['id']} **{r['name']}** — {r['price']} 幣"+(f"（{r['description']}）" if r["description"] else "") for r in rows) or "商店還沒上架，管理員用 `/商店新增`。"
    await interaction.response.send_message("🛒 **火焰幣商店**\n"+text+"\n購買：`/商店購買 編號`",ephemeral=True)

@bot.tree.command(name="商店新增",description="新增商店商品，可綁身分組自動發放（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def shop_add(interaction:discord.Interaction,名稱:str,價格:int,說明:str="",身分組:discord.Role|None=None):
    if not await require_active(interaction): return
    if 價格<0: await interaction.response.send_message("價格不能負數。",ephemeral=True); return
    with db() as conn:
        cur=conn.execute("INSERT INTO shop_items(guild_id,name,price,description,role_id) VALUES(?,?,?,?,?)",(interaction.guild.id,名稱[:80],價格,說明[:200],身分組.id if 身分組 else None))
    await interaction.response.send_message(f"✅ 商品 #{cur.lastrowid}「{名稱}」{價格} 幣已上架"+(f"，購買自動給「{身分組.name}」。" if 身分組 else "，購買後請管理員發獎。"),ephemeral=True)

@bot.tree.command(name="商店購買",description="用火焰幣購買商店商品")
async def shop_buy(interaction:discord.Interaction,編號:int):
    if not await require_active(interaction): return
    with db() as conn:
        item=conn.execute("SELECT * FROM shop_items WHERE id=? AND guild_id=? AND enabled=1",(編號,interaction.guild.id)).fetchone()
    if item is None: await interaction.response.send_message("找不到這個商品。",ephemeral=True); return
    w=wallet_row(interaction.guild.id,interaction.user.id)
    if w["coins"]<item["price"]:
        await interaction.response.send_message(f"火焰幣不足：需要 {item['price']}，你有 {w['coins']}。先 `/簽到`。",ephemeral=True); return
    role=interaction.guild.get_role(item["role_id"]) if item["role_id"] else None
    if item["role_id"] and role is None:
        await interaction.response.send_message("商品綁的身分組已被刪除，請管理員處理，未扣幣。",ephemeral=True); return
    with db() as conn:
        cur=conn.execute("UPDATE user_wallets SET coins=coins-? WHERE guild_id=? AND user_id=? AND coins>=?",(item["price"],interaction.guild.id,interaction.user.id,item["price"]))
        if cur.rowcount!=1:
            await interaction.response.send_message("火焰幣不足，未扣幣。",ephemeral=True); return
        conn.execute("INSERT INTO shop_purchases(guild_id,user_id,item_id,price,created_at) VALUES(?,?,?,?,?)",(interaction.guild.id,interaction.user.id,item["id"],item["price"],datetime.now(timezone.utc).isoformat()))
    extra=""
    if role and isinstance(interaction.user,discord.Member):
        try: await interaction.user.add_roles(role,reason="商店購買"); extra=f"，已給身分組「{role.name}」"
        except discord.Forbidden: extra="，但機器人權限不足給不了身分組，請找管理員（已扣幣請管理員補發）"
    await interaction.response.send_message(f"🛒 購買成功「{item['name']}」，扣 {item['price']} 幣{extra}。",ephemeral=True)

@bot.tree.command(name="商店刪除",description="下架商店商品（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def shop_delete(interaction:discord.Interaction,編號:int):
    with db() as conn: cur=conn.execute("UPDATE shop_items SET enabled=0 WHERE id=? AND guild_id=?",(編號,interaction.guild.id))
    await interaction.response.send_message("已下架。" if cur.rowcount else "找不到商品。",ephemeral=True)

# 5 工單
@bot.tree.command(name="工單設定",description="設定工單分類與客服身分組（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def ticket_setup(interaction:discord.Interaction,分類:discord.CategoryChannel|None=None,客服身分組:discord.Role|None=None):
    update_guild(interaction.guild.id,ticket_category_id=分類.id if 分類 else None,ticket_staff_role_id=客服身分組.id if 客服身分組 else None)
    await interaction.response.send_message("✅ 工單設定完成，再用 `/工單面板` 發開單按鈕。",ephemeral=True)

@bot.tree.command(name="工單面板",description="發工單客服面板到目前頻道（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def ticket_panel(interaction:discord.Interaction):
    if not await require_active(interaction): return
    view=discord.ui.View(timeout=None)
    view.add_item(discord.ui.Button(label="🎫 開啟工單",style=discord.ButtonStyle.primary,custom_id="flame_ticket:open"))
    e=discord.Embed(title="🎫 工單客服",description="有問題按下方按鈕，會開一個只有你和管理員看得到的私人頻道。",color=COLOR); e.set_footer(text=BRAND)
    await interaction.response.send_message(embed=e,view=view)

@bot.tree.command(name="工單關閉",description="關閉目前工單頻道（管理員或開單者）")
async def ticket_close(interaction:discord.Interaction):
    with db() as conn: t=conn.execute("SELECT * FROM tickets WHERE channel_id=? AND closed=0",(interaction.channel.id,)).fetchone()
    if t is None: await interaction.response.send_message("這裡不是工單頻道。",ephemeral=True); return
    is_admin=isinstance(interaction.user,discord.Member) and interaction.user.guild_permissions.administrator
    if not is_admin and interaction.user.id!=t["user_id"]:
        await interaction.response.send_message("只有管理員或開單者能關閉。",ephemeral=True); return
    with db() as conn: conn.execute("UPDATE tickets SET closed=1 WHERE channel_id=?",(interaction.channel.id,))
    await interaction.response.send_message("工單即將關閉，感謝使用 🔥")
    try: await interaction.channel.delete(reason="工單關閉")
    except discord.HTTPException: pass

# 6 自動管理
@bot.tree.command(name="自動管理開關",description="開啟或關閉自動刪廣告與髒話過濾（管理員）")
@app_commands.checks.has_permissions(administrator=True)
@app_commands.choices(動作=[app_commands.Choice(name="開啟",value=1),app_commands.Choice(name="關閉",value=0)])
async def automod_toggle(interaction:discord.Interaction,動作:app_commands.Choice[int]):
    update_guild(interaction.guild.id,automod_enabled=動作.value)
    await interaction.response.send_message(f"自動刪廣告／髒話過濾已{動作.name}。",ephemeral=True)

@bot.tree.command(name="髒話新增",description="新增自訂封鎖詞（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def badword_add(interaction:discord.Interaction,詞:str):
    with db() as conn: conn.execute("INSERT OR IGNORE INTO bad_words(guild_id,word) VALUES(?,?)",(interaction.guild.id,詞.strip()[:50]))
    await interaction.response.send_message(f"已封鎖「{詞.strip()[:50]}」，含此詞訊息會自動刪除。",ephemeral=True)

@bot.tree.command(name="髒話刪除",description="移除自訂封鎖詞（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def badword_del(interaction:discord.Interaction,詞:str):
    with db() as conn: cur=conn.execute("DELETE FROM bad_words WHERE guild_id=? AND word=?",(interaction.guild.id,詞.strip()))
    await interaction.response.send_message("已移除。" if cur.rowcount else "清單裡沒有這個詞。",ephemeral=True)

@bot.tree.command(name="髒話列表",description="看自訂封鎖詞（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def badword_list(interaction:discord.Interaction):
    with db() as conn: words=[r["word"] for r in conn.execute("SELECT word FROM bad_words WHERE guild_id=?",(interaction.guild.id,))]
    await interaction.response.send_message("自訂封鎖詞："+"、".join(words) if words else "還沒自訂封鎖詞（內建髒話與廣告規則仍生效）。",ephemeral=True)

# 4 投票
@bot.tree.command(name="投票開始",description="開始投票，選項用｜分隔，最多5個")
async def poll_start(interaction:discord.Interaction,問題:str,選項:str,分鐘:int=0):
    if not await require_active(interaction): return
    opts=[o.strip() for o in re.split(r"[｜|,，]",選項) if o.strip()][:5]
    if len(opts)<2: await interaction.response.send_message("至少給2個選項，用｜分隔。例：紅隊｜藍隊",ephemeral=True); return
    ends=(datetime.now(timezone.utc)+timedelta(minutes=分鐘)).isoformat() if 分鐘>0 else None
    with db() as conn:
        cur=conn.execute("INSERT INTO polls(guild_id,channel_id,question,options,ends_at,creator_id) VALUES(?,?,?,?,?,?)",(interaction.guild.id,interaction.channel.id,問題[:200],json.dumps(opts,ensure_ascii=False),ends,interaction.user.id))
        pid=cur.lastrowid; poll=conn.execute("SELECT * FROM polls WHERE id=?",(pid,)).fetchone()
    view=discord.ui.View(timeout=None)
    for i,o in enumerate(opts): view.add_item(discord.ui.Button(label=o[:80],style=discord.ButtonStyle.primary,custom_id=f"flame_poll:{pid}:{i}"))
    await interaction.response.send_message(embed=_poll_embed(poll),view=view)
    msg=await interaction.original_response()
    with db() as conn: conn.execute("UPDATE polls SET message_id=? WHERE id=?",(msg.id,pid))

@bot.tree.command(name="投票結束",description="結束投票並公布結果（發起人或管理員）")
async def poll_end(interaction:discord.Interaction,編號:int):
    with db() as conn: poll=conn.execute("SELECT * FROM polls WHERE id=? AND guild_id=?",(編號,interaction.guild.id)).fetchone()
    if poll is None: await interaction.response.send_message("找不到投票。",ephemeral=True); return
    is_admin=isinstance(interaction.user,discord.Member) and interaction.user.guild_permissions.administrator
    if not is_admin and interaction.user.id!=poll["creator_id"]:
        await interaction.response.send_message("只有發起人或管理員能結束。",ephemeral=True); return
    with db() as conn:
        conn.execute("UPDATE polls SET ended=1 WHERE id=?",(編號,)); poll=conn.execute("SELECT * FROM polls WHERE id=?",(編號,)).fetchone()
    await refresh_poll_message(編號)
    await interaction.response.send_message(embed=_poll_embed(poll))

# 8 組隊
@bot.tree.command(name="組隊開團",description="開遊戲組隊團，按鈕加入")
async def party_start(interaction:discord.Interaction,遊戲:str,人數:int,說明:str=""):
    if not await require_active(interaction): return
    if not 2<=人數<=25: await interaction.response.send_message("人數請填 2–25。",ephemeral=True); return
    with db() as conn:
        cur=conn.execute("INSERT INTO parties(guild_id,channel_id,game,need,note,host_id) VALUES(?,?,?,?,?,?)",(interaction.guild.id,interaction.channel.id,遊戲[:80],人數,說明[:200],interaction.user.id))
        pid=cur.lastrowid
        conn.execute("INSERT INTO party_members(party_id,user_id) VALUES(?,?)",(pid,interaction.user.id))
        party=conn.execute("SELECT * FROM parties WHERE id=?",(pid,)).fetchone()
    view=discord.ui.View(timeout=None)
    view.add_item(discord.ui.Button(label="🎮 加入",style=discord.ButtonStyle.success,custom_id=f"flame_party:{pid}:join"))
    view.add_item(discord.ui.Button(label="退出",style=discord.ButtonStyle.secondary,custom_id=f"flame_party:{pid}:leave"))
    await interaction.response.send_message(embed=_party_embed(party),view=view)
    msg=await interaction.original_response()
    with db() as conn: conn.execute("UPDATE parties SET message_id=? WHERE id=?",(msg.id,pid))

@bot.tree.command(name="組隊結束",description="結束組隊團（團長或管理員）")
async def party_end(interaction:discord.Interaction,編號:int):
    with db() as conn: party=conn.execute("SELECT * FROM parties WHERE id=? AND guild_id=?",(編號,interaction.guild.id)).fetchone()
    if party is None: await interaction.response.send_message("找不到這團。",ephemeral=True); return
    is_admin=isinstance(interaction.user,discord.Member) and interaction.user.guild_permissions.administrator
    if not is_admin and interaction.user.id!=party["host_id"]:
        await interaction.response.send_message("只有團長或管理員能結束。",ephemeral=True); return
    with db() as conn: conn.execute("UPDATE parties SET ended=1 WHERE id=?",(編號,))
    await refresh_party_message(編號)
    await interaction.response.send_message(f"組隊 #{編號} 已結束。",ephemeral=True)

# 14 開播通知
@bot.tree.command(name="開播通知設定",description="設定 YouTube 新片/Twitch 開播通知（管理員）")
@app_commands.checks.has_permissions(administrator=True)
@app_commands.choices(平台=[app_commands.Choice(name="YouTube（填頻道ID，UC開頭）",value="youtube"),app_commands.Choice(name="Twitch（填帳號名稱）",value="twitch")])
async def stream_setup(interaction:discord.Interaction,平台:app_commands.Choice[str],帳號:str,通知頻道:discord.TextChannel):
    if not await require_active(interaction): return
    account=帳號.strip().lstrip("@")
    if 平台.value=="youtube" and not account.startswith("UC"):
        await interaction.response.send_message("YouTube 請填頻道ID（UC開頭，在頻道「關於」頁可看），不是頻道名稱。",ephemeral=True); return
    with db() as conn:
        conn.execute("INSERT INTO stream_subs(guild_id,platform,account,notify_channel_id) VALUES(?,?,?,?) ON CONFLICT(guild_id,platform,account) DO UPDATE SET notify_channel_id=excluded.notify_channel_id,enabled=1",(interaction.guild.id,平台.value,account,通知頻道.id))
    await interaction.response.send_message(f"✅ 已設定 {平台.value}「{account}」通知到 {通知頻道.mention}，每5分鐘檢查一次，新片/開播會通知（第一次只記錄不通知舊片）。",ephemeral=True)

@bot.tree.command(name="開播通知列表",description="看開播通知設定（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def stream_list(interaction:discord.Interaction):
    with db() as conn: rows=conn.execute("SELECT * FROM stream_subs WHERE guild_id=? AND enabled=1",(interaction.guild.id,)).fetchall()
    text="\n".join(f"#{r['id']} {r['platform']} {r['account']} → <#{r['notify_channel_id']}>" for r in rows) or "還沒設定，用 `/開播通知設定`。"
    await interaction.response.send_message("📺 **開播通知**\n"+text,ephemeral=True)

@bot.tree.command(name="開播通知刪除",description="刪除開播通知設定（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def stream_delete(interaction:discord.Interaction,編號:int):
    with db() as conn: cur=conn.execute("UPDATE stream_subs SET enabled=0 WHERE id=? AND guild_id=?",(編號,interaction.guild.id))
    await interaction.response.send_message("已刪除。" if cur.rowcount else "找不到設定。",ephemeral=True)

async def check_streams():
    with db() as conn: subs=conn.execute("SELECT * FROM stream_subs WHERE enabled=1").fetchall()
    for sub in subs:
        if not is_active(ensure_guild(sub["guild_id"])): continue
        guild=bot.get_guild(sub["guild_id"])
        ch=guild.get_channel(sub["notify_channel_id"]) if guild else None
        if not isinstance(ch,discord.TextChannel): continue
        try:
            timeout=aiohttp.ClientTimeout(total=8)
            async with aiohttp.ClientSession(timeout=timeout) as session:
                if sub["platform"]=="youtube":
                    async with session.get(f"https://www.youtube.com/feeds/videos.xml?channel_id={sub['account']}") as resp:
                        if resp.status!=200: continue
                        body=await resp.text()
                    m=re.search(r"<yt:videoId>([^<]+)</yt:videoId>",body)
                    t=re.search(r"<entry>.*?<title>([^<]+)</title>",body,re.S)
                    if not m: continue
                    vid=m.group(1)
                    if sub["last_id"] is None:
                        with db() as conn: conn.execute("UPDATE stream_subs SET last_id=? WHERE id=?",(vid,sub["id"]))
                    elif vid!=sub["last_id"]:
                        with db() as conn: conn.execute("UPDATE stream_subs SET last_id=? WHERE id=?",(vid,sub["id"]))
                        await ch.send(f"📺 YouTube 新影片：**{t.group(1) if t else ''}**\nhttps://www.youtube.com/watch?v={vid}")
                else:
                    async with session.get(f"https://decapi.me/twitch/uptime/{sub['account']}") as resp:
                        if resp.status!=200: continue
                        body=(await resp.text()).strip()
                    live="offline" not in body.lower() and "not found" not in body.lower()
                    if live and sub["last_id"]!="live":
                        with db() as conn: conn.execute("UPDATE stream_subs SET last_id='live' WHERE id=?",(sub["id"],))
                        await ch.send(f"🔴 Twitch 開播了！**{sub['account']}** 已直播 {body}\nhttps://www.twitch.tv/{sub['account']}")
                    elif not live and sub["last_id"]=="live":
                        with db() as conn: conn.execute("UPDATE stream_subs SET last_id=NULL WHERE id=?",(sub["id"],))
        except Exception:
            continue

# 17 警告踢人紀錄
@bot.tree.command(name="警告",description="警告成員並記錄（管理員）")
@app_commands.checks.has_permissions(moderate_members=True)
async def warn_cmd(interaction:discord.Interaction,成員:discord.Member,原因:str):
    log_mod(interaction.guild.id,成員.id,interaction.user.id,"警告",原因)
    with db() as conn: cnt=conn.execute("SELECT COUNT(*) c FROM mod_logs WHERE guild_id=? AND user_id=? AND action='警告'",(interaction.guild.id,成員.id)).fetchone()["c"]
    try: await 成員.send(f"你在「{interaction.guild.name}」收到警告：{原因}（累計 {cnt} 次）")
    except discord.HTTPException: pass
    await interaction.response.send_message(f"⚠️ 已警告 {成員.mention}：{原因}（累計 {cnt} 次）",ephemeral=True)

@bot.tree.command(name="警告紀錄",description="看成員警告與管理紀錄（管理員）")
@app_commands.checks.has_permissions(moderate_members=True)
async def warn_history(interaction:discord.Interaction,成員:discord.Member):
    with db() as conn: rows=conn.execute("SELECT * FROM mod_logs WHERE guild_id=? AND user_id=? ORDER BY id DESC LIMIT 15",(interaction.guild.id,成員.id)).fetchall()
    text="\n".join(f"{r['created_at'][:10]} {r['action']}：{r['reason'] or '—'}（<@{r['moderator_id']}>）" for r in rows) or "沒有紀錄，是好成員 👍"
    await interaction.response.send_message(f"📋 {成員.mention} 管理紀錄\n"+text,ephemeral=True)

@bot.tree.command(name="踢出",description="踢出成員並記錄原因（管理員）")
@app_commands.checks.has_permissions(kick_members=True)
async def kick_cmd(interaction:discord.Interaction,成員:discord.Member,原因:str="未說明"):
    if 成員.id==interaction.user.id: await interaction.response.send_message("不能踢自己。",ephemeral=True); return
    log_mod(interaction.guild.id,成員.id,interaction.user.id,"踢出",原因)
    try: await 成員.send(f"你已被踢出「{interaction.guild.name}」：{原因}")
    except discord.HTTPException: pass
    try: await 成員.kick(reason=原因)
    except discord.Forbidden:
        await interaction.response.send_message("踢不了：機器人身分組要比對方高，且要有踢出權限。",ephemeral=True); return
    await interaction.response.send_message(f"👢 已踢出 {成員}：{原因}，紀錄已保存。",ephemeral=True)

@bot.tree.command(name="管理紀錄",description="看最近管理動作（管理員）")
@app_commands.checks.has_permissions(moderate_members=True)
async def mod_history(interaction:discord.Interaction):
    with db() as conn: rows=conn.execute("SELECT * FROM mod_logs WHERE guild_id=? ORDER BY id DESC LIMIT 15",(interaction.guild.id,)).fetchall()
    text="\n".join(f"{r['created_at'][:10]} {r['action']} <@{r['user_id']}>：{r['reason'] or '—'}" for r in rows) or "還沒有管理紀錄。"
    await interaction.response.send_message("📋 **最近管理紀錄**\n"+text,ephemeral=True)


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

    # 投票到期結算 + 開播檢查（每5分鐘）
    with db() as conn:
        due_polls=conn.execute("SELECT id FROM polls WHERE ended=0 AND ends_at IS NOT NULL AND ends_at<=?",(now_utc.isoformat(),)).fetchall()
        for dp in due_polls: conn.execute("UPDATE polls SET ended=1 WHERE id=?",(dp["id"],))
    for dp in due_polls: await refresh_poll_message(dp["id"])
    if now_tw.minute%5==0:
        await check_streams()
    # 試用提醒：剩 3 天內、每天晚上 8 點提醒一次；到期通知一次
    if hhmm != "20:00":
        return
    with db() as conn:
        guild_rows = conn.execute("SELECT * FROM guilds").fetchall()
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
        if is_lifetime(row):
            continue
        if is_active(row):
            if trial_days_left(row) <= 3 and row["trial_reminded_date"] != today:
                await channel.send(
                    f"🔥 火焰 DC 機器人還剩約 {trial_days_left(row)} 天到期。"
                    f"續費：{PRICE_TEXT}，管理員輸入 `/開版啟用` 可往後累加。"
                )
                update_guild(row["guild_id"], trial_reminded_date=today)
        elif not row["expired_notified"]:
            await channel.send(
                "🔥 使用期限已到期，功能已暫停（設定保留）。"
                f"續費：{PRICE_TEXT}，取得序號後管理員輸入 `/開版啟用` 立刻恢復。"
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
ADMIN_HTML="""<!doctype html><html lang=zh-Hant><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>火焰DC序號後台</title><style>body{font-family:sans-serif;background:#0d0a06;color:#f5e6c8;max-width:720px;margin:auto;padding:20px}input,button{font-size:18px;padding:12px;margin:6px 0;width:100%;box-sizing:border-box}button{background:linear-gradient(180deg,#f6d27a,#d9a441);color:#1a1205;border:0;border-radius:12px;font-weight:bold}input{background:#1c150b;color:#f5e6c8;border:1px solid #8a6a2f;border-radius:10px}.row{display:grid;grid-template-columns:1fr 1fr;gap:10px}.card{background:#171208;border:1px solid #8a6a2f;padding:16px;border-radius:14px;margin:14px 0}small{color:#bbb}</style></head><body><h1>🔥 火焰DC序號後台</h1><p>輸入金鑰後才能產生、查詢、作廢。</p><input id=key type=password placeholder=管理金鑰><div class=row><button onclick=gen('monthly')>月費序號</button><button onclick=gen('quarterly')>季費序號</button><button onclick=gen('yearly')>年費序號</button><button onclick=gen('lifetime')>買斷序號</button></div><div class=card><b>產生的序號</b><input id=code readonly placeholder=還沒產生><button onclick=copyCode()>一鍵複製</button><div id=msg></div></div><button onclick=listSerials()>查詢序號</button><div id=list></div><script>const H=()=>({'Content-Type':'application/json','X-Admin-Key':key.value});async function gen(plan){let r=await fetch('/api/serials',{method:'POST',headers:H(),body:JSON.stringify({plan,count:1})});let d=await r.json();if(!d.ok){msg.textContent=d.error||'失敗';return}code.value=d.codes[0];msg.textContent=d.plan_label+'，請立刻複製保存';listSerials()}async function copyCode(){if(!code.value)return;await navigator.clipboard.writeText(code.value);msg.textContent='已複製'}async function listSerials(){let r=await fetch('/api/serials',{headers:H()});let d=await r.json();if(!d.ok){list.innerHTML='<p>'+(d.error||'失敗')+'</p>';return}list.innerHTML=d.serials.map(x=>{let st=x.revoked?'已作廢':x.used_guild_id?'已使用':'未使用';let exp=x.plan=='lifetime'?'永久有效':(x.days+'天');return '<div class=card>尾碼 '+x.code_hint+'<br>種類：'+x.plan+'<br>狀態：'+st+'<br>期限：'+exp+(x.revoked||x.used_guild_id?'':'<button onclick=revoke('+x.id+')>作廢</button>')+'</div>'}).join('')||'<p>目前沒有序號</p>'}async function revoke(id){if(!confirm('確定要作廢這組序號嗎？'))return;let r=await fetch('/api/serials/revoke',{method:'POST',headers:H(),body:JSON.stringify({id})});let d=await r.json();alert(d.ok?'已作廢':d.error);listSerials()}</script></body></html>"""

class _HealthHandler(BaseHTTPRequestHandler):
    def _send(self, status, obj):
        body=json.dumps(obj,ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type","application/json; charset=utf-8")
        self.send_header("Content-Length",str(len(body)))
        self.send_header("Access-Control-Allow-Origin","*")
        self.send_header("Access-Control-Allow-Headers","Content-Type, X-Admin-Key")
        self.send_header("Access-Control-Allow-Methods","GET, POST, OPTIONS")
        self.end_headers(); self.wfile.write(body)
    def do_OPTIONS(self):
        self._send(200,{"ok":True})
    def _admin_ok(self):
        key=self.headers.get("X-Admin-Key","")
        return bool(ADMIN_API_KEY) and hmac.compare_digest(key,ADMIN_API_KEY)
    def _body(self):
        try:
            n=int(self.headers.get("Content-Length","0")); return json.loads(self.rfile.read(n) or b"{}")
        except Exception: return {}
    def do_GET(self):
        path=self.path.split("?",1)[0]
        if path=="/admin":
            body=ADMIN_HTML.encode("utf-8"); self.send_response(200); self.send_header("Content-Type","text/html; charset=utf-8"); self.send_header("Content-Length",str(len(body))); self.end_headers(); self.wfile.write(body); return
        if path in ("/","/healthz"):
            self._send(200,{"ok":True,"service":"flame-dc-bot","bot_ready":bot.is_ready(),"features":{"owner_welcome_dm":True},"plans":{k:{"label":v["label"],"days":v["days"],"price":v["price"]} for k,v in PLANS.items()}}); return
        if path=="/api/serials":
            if not self._admin_ok(): self._send(401,{"ok":False,"error":"管理金鑰不正確"}); return
            self._send(200,{"ok":True,"serials":list_serials()}); return
        self._send(404,{"ok":False,"error":"not found"})
    def do_POST(self):
        path=self.path.split("?",1)[0]
        if path not in ("/api/serials","/api/serials/revoke"):
            self._send(404,{"ok":False,"error":"not found"}); return
        if not self._admin_ok(): self._send(401,{"ok":False,"error":"管理金鑰不正確"}); return
        data=self._body()
        if path=="/api/serials":
            try:
                plan=normalize_plan(data.get("plan","lifetime"))
            except ValueError as e:
                self._send(400,{"ok":False,"error":str(e)}); return
            codes=generate_serials(data.get("count",1),str(data.get("note","")),plan)
            info=PLANS[plan]
            self._send(200,{"ok":True,"codes":codes,"plan":plan,"plan_label":info["label"],
                "days":info["days"],"price":info["price"],
                "warning":"序號只顯示這一次，請立刻複製保存"})
        else:
            ok=revoke_serial(int(data.get("id",0)))
            self._send(200 if ok else 400,{"ok":ok,"error":None if ok else "找不到或已使用，不能作廢"})
    def log_message(self, format, *args):
        pass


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
