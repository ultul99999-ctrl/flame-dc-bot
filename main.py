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

            CREATE TABLE IF NOT EXISTS invite_snapshot (guild_id INTEGER NOT NULL, code TEXT NOT NULL, uses INTEGER NOT NULL DEFAULT 0, inviter_id INTEGER, PRIMARY KEY(guild_id,code));
            CREATE TABLE IF NOT EXISTS invite_joins (guild_id INTEGER NOT NULL, invited_id INTEGER NOT NULL, inviter_id INTEGER NOT NULL, code TEXT, joined_at TEXT NOT NULL, left_at TEXT, PRIMARY KEY(guild_id,invited_id));
            CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY AUTOINCREMENT, guild_id INTEGER NOT NULL, channel_id INTEGER NOT NULL, message_id INTEGER, title TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', event_time TEXT NOT NULL, capacity INTEGER NOT NULL DEFAULT 0, host_id INTEGER NOT NULL, cancelled INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS event_signups (event_id INTEGER NOT NULL, user_id INTEGER NOT NULL, signed_at TEXT NOT NULL, PRIMARY KEY(event_id,user_id));
            CREATE TABLE IF NOT EXISTS keyword_replies (guild_id INTEGER NOT NULL, keyword TEXT NOT NULL, reply TEXT NOT NULL, PRIMARY KEY(guild_id,keyword));
            CREATE TABLE IF NOT EXISTS birthdays (guild_id INTEGER NOT NULL, user_id INTEGER NOT NULL, month INTEGER NOT NULL, day INTEGER NOT NULL, last_sent_year INTEGER, PRIMARY KEY(guild_id,user_id));
            CREATE TABLE IF NOT EXISTS reminders (id INTEGER PRIMARY KEY AUTOINCREMENT, guild_id INTEGER NOT NULL, user_id INTEGER NOT NULL, channel_id INTEGER, content TEXT NOT NULL, remind_at TEXT NOT NULL, sent INTEGER NOT NULL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS suggestions (id INTEGER PRIMARY KEY AUTOINCREMENT, guild_id INTEGER NOT NULL, user_id INTEGER NOT NULL, content TEXT NOT NULL, created_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS message_stats (guild_id INTEGER NOT NULL, day TEXT NOT NULL, count INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(guild_id,day));
            CREATE TABLE IF NOT EXISTS voice_rewards (guild_id INTEGER NOT NULL, user_id INTEGER NOT NULL, day TEXT NOT NULL, minutes INTEGER NOT NULL DEFAULT 0, coins INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(guild_id,user_id,day));
            CREATE TABLE IF NOT EXISTS fortune_draws (guild_id INTEGER NOT NULL, user_id INTEGER NOT NULL, day TEXT NOT NULL, result TEXT NOT NULL, PRIMARY KEY(guild_id,user_id,day));
            CREATE TABLE IF NOT EXISTS pets (guild_id INTEGER NOT NULL, user_id INTEGER NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL, exp INTEGER NOT NULL DEFAULT 0, hunger INTEGER NOT NULL DEFAULT 80, mood INTEGER NOT NULL DEFAULT 80, bond INTEGER NOT NULL DEFAULT 0, adopted_at TEXT NOT NULL, PRIMARY KEY(guild_id,user_id));
            CREATE TABLE IF NOT EXISTS deleted_messages (id INTEGER PRIMARY KEY AUTOINCREMENT, guild_id INTEGER NOT NULL, channel_id INTEGER NOT NULL, author_id INTEGER NOT NULL, content TEXT, deleted_at TEXT NOT NULL);

            CREATE TABLE IF NOT EXISTS temp_roles (guild_id INTEGER NOT NULL, user_id INTEGER NOT NULL, role_id INTEGER NOT NULL, expires_at TEXT NOT NULL, done INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(guild_id,user_id,role_id));
            CREATE TABLE IF NOT EXISTS poll_giveaways (poll_id INTEGER PRIMARY KEY, guild_id INTEGER NOT NULL, prize TEXT NOT NULL, ends_at TEXT NOT NULL, done INTEGER NOT NULL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS qa_pairs (guild_id INTEGER NOT NULL, keyword TEXT NOT NULL, answer TEXT NOT NULL, PRIMARY KEY(guild_id,keyword));
            CREATE TABLE IF NOT EXISTS game_records (guild_id INTEGER NOT NULL, user_id INTEGER NOT NULL, game TEXT NOT NULL, wins INTEGER NOT NULL DEFAULT 0, losses INTEGER NOT NULL DEFAULT 0, note TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL, PRIMARY KEY(guild_id,user_id,game));
            CREATE TABLE IF NOT EXISTS daily_task_done (guild_id INTEGER NOT NULL, user_id INTEGER NOT NULL, day TEXT NOT NULL, task_key TEXT NOT NULL, PRIMARY KEY(guild_id,user_id,day,task_key));
            CREATE TABLE IF NOT EXISTS discount_codes (guild_id INTEGER NOT NULL, code TEXT NOT NULL, percent INTEGER NOT NULL, uses_left INTEGER NOT NULL DEFAULT 100, PRIMARY KEY(guild_id,code));
            CREATE TABLE IF NOT EXISTS point_exchanges (id INTEGER PRIMARY KEY AUTOINCREMENT, guild_id INTEGER NOT NULL, user_id INTEGER NOT NULL, item TEXT NOT NULL, cost INTEGER NOT NULL, created_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS voice_notes (id INTEGER PRIMARY KEY AUTOINCREMENT, guild_id INTEGER NOT NULL, user_id INTEGER NOT NULL, title TEXT NOT NULL, content TEXT NOT NULL, created_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS stock_watch (guild_id INTEGER NOT NULL, user_id INTEGER NOT NULL, code TEXT NOT NULL, name TEXT NOT NULL DEFAULT '', PRIMARY KEY(guild_id,user_id,code));
            CREATE TABLE IF NOT EXISTS link_whitelist (guild_id INTEGER NOT NULL, domain TEXT NOT NULL, PRIMARY KEY(guild_id,domain));
            CREATE TABLE IF NOT EXISTS image_review_queue (id INTEGER PRIMARY KEY AUTOINCREMENT, guild_id INTEGER NOT NULL, channel_id INTEGER NOT NULL, author_id INTEGER NOT NULL, content TEXT, image_url TEXT NOT NULL, done INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL);

            CREATE TABLE IF NOT EXISTS gacha_cards (id INTEGER PRIMARY KEY AUTOINCREMENT, guild_id INTEGER NOT NULL, user_id INTEGER NOT NULL, rarity TEXT NOT NULL, name TEXT NOT NULL, created_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS word_chain (guild_id INTEGER NOT NULL, channel_id INTEGER NOT NULL, last_word TEXT NOT NULL, last_user INTEGER, active INTEGER NOT NULL DEFAULT 1, PRIMARY KEY(guild_id,channel_id));
            CREATE TABLE IF NOT EXISTS quiz_sessions (guild_id INTEGER NOT NULL, channel_id INTEGER NOT NULL, question TEXT NOT NULL, answer TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL, PRIMARY KEY(guild_id,channel_id));
            CREATE TABLE IF NOT EXISTS quiz_scores (guild_id INTEGER NOT NULL, user_id INTEGER NOT NULL, score INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(guild_id,user_id));
            CREATE TABLE IF NOT EXISTS auctions (id INTEGER PRIMARY KEY AUTOINCREMENT, guild_id INTEGER NOT NULL, seller_id INTEGER NOT NULL, item TEXT NOT NULL, start_price INTEGER NOT NULL, current_price INTEGER NOT NULL, bidder_id INTEGER, ends_at TEXT NOT NULL, done INTEGER NOT NULL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS trades (id INTEGER PRIMARY KEY AUTOINCREMENT, guild_id INTEGER NOT NULL, from_id INTEGER NOT NULL, to_id INTEGER NOT NULL, coins INTEGER NOT NULL, note TEXT NOT NULL DEFAULT '', done INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS red_packets (id INTEGER PRIMARY KEY AUTOINCREMENT, guild_id INTEGER NOT NULL, sender_id INTEGER NOT NULL, total INTEGER NOT NULL, parts INTEGER NOT NULL, remaining_coins INTEGER NOT NULL, remaining_parts INTEGER NOT NULL, created_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS red_packet_claims (packet_id INTEGER NOT NULL, user_id INTEGER NOT NULL, coins INTEGER NOT NULL, PRIMARY KEY(packet_id,user_id));
            CREATE TABLE IF NOT EXISTS wishes (id INTEGER PRIMARY KEY AUTOINCREMENT, guild_id INTEGER NOT NULL, user_id INTEGER NOT NULL, wish TEXT NOT NULL, created_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS bottles (id INTEGER PRIMARY KEY AUTOINCREMENT, guild_id INTEGER NOT NULL, user_id INTEGER NOT NULL, content TEXT NOT NULL, created_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS song_queue (id INTEGER PRIMARY KEY AUTOINCREMENT, guild_id INTEGER NOT NULL, user_id INTEGER NOT NULL, song TEXT NOT NULL, done INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS voice_effects (guild_id INTEGER NOT NULL, user_id INTEGER NOT NULL, effect TEXT NOT NULL, PRIMARY KEY(guild_id,user_id));
            CREATE TABLE IF NOT EXISTS meeting_notes (id INTEGER PRIMARY KEY AUTOINCREMENT, guild_id INTEGER NOT NULL, user_id INTEGER NOT NULL, title TEXT NOT NULL, content TEXT NOT NULL, created_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS anon_polls (id INTEGER PRIMARY KEY AUTOINCREMENT, guild_id INTEGER NOT NULL, channel_id INTEGER NOT NULL, question TEXT NOT NULL, options TEXT NOT NULL, creator_id INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS anon_poll_votes (poll_id INTEGER NOT NULL, user_id INTEGER NOT NULL, choice INTEGER NOT NULL, PRIMARY KEY(poll_id,user_id));
            CREATE TABLE IF NOT EXISTS matches (id INTEGER PRIMARY KEY AUTOINCREMENT, guild_id INTEGER NOT NULL, team1 TEXT NOT NULL, team2 TEXT NOT NULL, match_time TEXT NOT NULL, score1 INTEGER NOT NULL DEFAULT 0, score2 INTEGER NOT NULL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS waitlist (event_id INTEGER NOT NULL, guild_id INTEGER NOT NULL, user_id INTEGER NOT NULL, created_at TEXT NOT NULL, PRIMARY KEY(event_id,user_id));
            CREATE TABLE IF NOT EXISTS leave_requests (id INTEGER PRIMARY KEY AUTOINCREMENT, guild_id INTEGER NOT NULL, user_id INTEGER NOT NULL, leave_date TEXT NOT NULL, reason TEXT NOT NULL, status TEXT NOT NULL DEFAULT '待核准', created_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS duty_roster (guild_id INTEGER NOT NULL, weekday TEXT NOT NULL, user_id INTEGER NOT NULL, PRIMARY KEY(guild_id,weekday));
            CREATE TABLE IF NOT EXISTS festival_events (id INTEGER PRIMARY KEY AUTOINCREMENT, guild_id INTEGER NOT NULL, festival TEXT NOT NULL, event_date TEXT NOT NULL, content TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS limited_tasks (id INTEGER PRIMARY KEY AUTOINCREMENT, guild_id INTEGER NOT NULL, title TEXT NOT NULL, reward INTEGER NOT NULL, ends_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS limited_task_done (task_id INTEGER NOT NULL, user_id INTEGER NOT NULL, PRIMARY KEY(task_id,user_id));
            CREATE TABLE IF NOT EXISTS rpg_cooldowns (guild_id INTEGER NOT NULL, user_id INTEGER NOT NULL, action TEXT NOT NULL, last_at TEXT NOT NULL, PRIMARY KEY(guild_id,user_id,action));
            CREATE TABLE IF NOT EXISTS farm_plots (guild_id INTEGER NOT NULL, user_id INTEGER NOT NULL, crop TEXT NOT NULL, ready_at TEXT NOT NULL, PRIMARY KEY(guild_id,user_id));
            CREATE TABLE IF NOT EXISTS marriages (guild_id INTEGER NOT NULL, user1 INTEGER NOT NULL, user2 INTEGER NOT NULL, married_at TEXT NOT NULL, PRIMARY KEY(guild_id,user1));
            CREATE TABLE IF NOT EXISTS marriage_proposals (guild_id INTEGER NOT NULL, from_id INTEGER NOT NULL, to_id INTEGER NOT NULL, created_at TEXT NOT NULL, PRIMARY KEY(guild_id,from_id,to_id));
            CREATE TABLE IF NOT EXISTS mentors (guild_id INTEGER NOT NULL, mentor_id INTEGER NOT NULL, student_id INTEGER NOT NULL, PRIMARY KEY(guild_id,student_id));
            CREATE TABLE IF NOT EXISTS friends (guild_id INTEGER NOT NULL, user_id INTEGER NOT NULL, friend_id INTEGER NOT NULL, PRIMARY KEY(guild_id,user_id,friend_id));
            CREATE TABLE IF NOT EXISTS blacklists (guild_id INTEGER NOT NULL, user_id INTEGER NOT NULL, blocked_id INTEGER NOT NULL, PRIMARY KEY(guild_id,user_id,blocked_id));
            CREATE TABLE IF NOT EXISTS reports (id INTEGER PRIMARY KEY AUTOINCREMENT, guild_id INTEGER NOT NULL, reporter_id INTEGER NOT NULL, target_id INTEGER NOT NULL, reason TEXT NOT NULL, status TEXT NOT NULL DEFAULT '待處理', created_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS appeals (id INTEGER PRIMARY KEY AUTOINCREMENT, guild_id INTEGER NOT NULL, user_id INTEGER NOT NULL, content TEXT NOT NULL, status TEXT NOT NULL DEFAULT '待處理', created_at TEXT NOT NULL);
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
                         ("ticket_category_id","INTEGER"),("ticket_staff_role_id","INTEGER"),
                         ("verify_role_id","INTEGER"),("verify_channel_id","INTEGER"),
                         ("birthday_channel_id","INTEGER"),("suggestion_channel_id","INTEGER"),
                         ("weekly_channel_id","INTEGER"),("weekly_enabled","INTEGER NOT NULL DEFAULT 0"),("weekly_last","TEXT"),
                         ("voice_reward_coins","INTEGER NOT NULL DEFAULT 0"),
                         ("delete_log_enabled","INTEGER NOT NULL DEFAULT 0"),
                         ("welcome_card_enabled","INTEGER NOT NULL DEFAULT 0"),("leave_channel_id","INTEGER"),("leave_message","TEXT"),
                         ("antispam_enabled","INTEGER NOT NULL DEFAULT 0"),("image_review_enabled","INTEGER NOT NULL DEFAULT 0"),
                         ("news_channel_id","INTEGER"),("news_enabled","INTEGER NOT NULL DEFAULT 0"),("news_last","TEXT"),
                         ("confession_channel_id","INTEGER"),("anon_channel_id","INTEGER"),
                         ("cross_channel_id","INTEGER"),("cross_enabled","INTEGER NOT NULL DEFAULT 0")]:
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
intents.message_content = True
intents.invites = True  # 防詐看連結需要（要開 Message Content Intent）

bot = commands.Bot(command_prefix="!", intents=intents)

# 違規次數（記憶體，3 次就暫時禁言 10 分鐘）
violation_counts: dict[tuple[int, int], int] = {}


@bot.event
async def on_ready() -> None:
    init_db()
    for guild in bot.guilds:
        ensure_guild(guild.id)
        await cache_invites(guild)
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


def local_phishing_reason(message_text: str, extra_whitelist=None) -> str | None:
    """本機規則判斷，回傳擋下原因；沒問題回 None。"""
    urls = URL_RE.findall(message_text)
    if not urls:
        return None
    lowered = message_text.lower()
    has_keyword = any(k in lowered for k in PHISHING_KEYWORDS)
    for url in urls:
        domain = domain_of(url)
        if not domain or is_whitelisted(domain) or (extra_whitelist and any(domain==d or domain.endswith('.'+d) for d in extra_whitelist)):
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
    # 防洗版
    if not is_mod and row["antispam_enabled"]:
        import time as _t
        now_t=_t.time(); key=(message.guild.id,message.author.id)
        hist=[(t,c) for t,c in spam_track.get(key,[]) if now_t-t<10]
        hist.append((now_t,message.content)); spam_track[key]=hist
        recent=[c for t,c in hist if now_t-t<5]
        if len(recent)>5 or (len(hist)>=3 and len({c for t,c in hist[-3:]})==1 and message.content):
            try: await message.delete()
            except discord.Forbidden: pass
            warn=await message.channel.send(f"🧹 {message.author.mention} 洗版訊息已刪除，請放慢速度。")
            await warn.delete(delay=8); return
    # 圖片審核
    if not is_mod and row["image_review_enabled"] and row["log_channel_id"]:
        imgs=[a for a in message.attachments if (a.content_type or "").startswith("image/")]
        if imgs:
            with db() as conn:
                cur=conn.execute("INSERT INTO image_review_queue(guild_id,channel_id,author_id,content,image_url,created_at) VALUES(?,?,?,?,?,?)",
                    (message.guild.id,message.channel.id,message.author.id,(message.content or "")[:500],imgs[0].url,datetime.now(timezone.utc).isoformat()))
                qid=cur.lastrowid
            try: await message.delete()
            except discord.Forbidden: pass
            ch=message.guild.get_channel(row["log_channel_id"])
            if isinstance(ch,discord.TextChannel):
                view=discord.ui.View(timeout=None)
                view.add_item(discord.ui.Button(label="✅ 通過發出",style=discord.ButtonStyle.success,custom_id=f"flame_imgrev:{qid}:ok"))
                view.add_item(discord.ui.Button(label="🚫 駁回",style=discord.ButtonStyle.danger,custom_id=f"flame_imgrev:{qid}:no"))
                e=discord.Embed(title=f"🖼️ 圖片審核 #{qid}",description=f"{message.author.mention} 在 {message.channel.mention} " + (message.content or ""),color=COLOR)
                e.set_image(url=imgs[0].url)
                try: await ch.send(embed=e,view=view)
                except discord.Forbidden: pass
            warn=await message.channel.send(f"🖼️ {message.author.mention} 圖片已送審核，通過後會發出。")
            await warn.delete(delay=8); return
    reason = None
    if not is_mod:
        if row["automod_enabled"]:
            reason = automod_reason(message)
        if reason is None and row["antiphish"]:
            reason = local_phishing_reason(message.content, _guild_whitelist(message.guild.id))
            if reason is None:
                for url in URL_RE.findall(message.content):
                    if not is_whitelisted(domain_of(url)):
                        reason = await urlhaus_reason(url)
                        if reason:
                            break
    if reason is None:
        # 文字接龍
        with db() as conn:
            chain=conn.execute("SELECT * FROM word_chain WHERE guild_id=? AND channel_id=? AND active=1",(message.guild.id,message.channel.id)).fetchone()
        if chain and message.content and not message.content.startswith("/"):
            word=message.content.strip()
            if len(word)>=2 and word[0]==chain["last_word"][-1] and chain["last_user"]!=message.author.id:
                with db() as conn: conn.execute("UPDATE word_chain SET last_word=?,last_user=? WHERE guild_id=? AND channel_id=?",(word[:20],message.author.id,message.guild.id,message.channel.id))
                try: await message.add_reaction("✅")
                except discord.HTTPException: pass
        # 跨伺服器聊天同步
        if row["cross_enabled"] and row["cross_channel_id"] and message.channel.id==row["cross_channel_id"]:
            with db() as conn: others=conn.execute("SELECT * FROM guilds WHERE cross_enabled=1 AND cross_channel_id IS NOT NULL AND guild_id!=?",(message.guild.id,)).fetchall()
            for other in others:
                if not is_active(other): continue
                og=bot.get_guild(other["guild_id"])
                if og is None: continue
                och=og.get_channel(other["cross_channel_id"])
                if isinstance(och,discord.TextChannel):
                    try: await och.send(f"🌐 [{message.guild.name}] {message.author.display_name}：{message.content[:800]}")
                    except discord.Forbidden: pass
        with db() as conn:
            conn.execute("INSERT INTO message_stats(guild_id,day,count) VALUES(?,?,1) ON CONFLICT(guild_id,day) DO UPDATE SET count=count+1",
                (message.guild.id,datetime.now(TAIPEI).strftime("%Y-%m-%d")))
            kws=conn.execute("SELECT keyword,reply FROM keyword_replies WHERE guild_id=?",(message.guild.id,)).fetchall()
            qas=conn.execute("SELECT keyword,answer FROM qa_pairs WHERE guild_id=?",(message.guild.id,)).fetchall()
        for qa in qas:
            if qa["keyword"].lower() in message.content.lower() and ("?" in message.content or "？" in message.content or "嗎" in message.content):
                try: await message.channel.send(f"🤖 {qa['answer'][:1900]}")
                except discord.Forbidden: pass
                break
        for kw in kws:
            if kw["keyword"] and kw["keyword"].lower() in message.content.lower():
                import time as _t
                k=(message.guild.id,message.channel.id,kw["keyword"])
                if _t.time()-keyword_cooldown.get(k,0)>=30:
                    keyword_cooldown[k]=_t.time()
                    try: await message.channel.send(kw["reply"][:2000])
                    except discord.Forbidden: pass
                break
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
    await track_invite_join(member)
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
            if row["welcome_card_enabled"]:
                card=await make_welcome_card(member)
                if card:
                    try: await channel.send(file=card)
                    except discord.Forbidden: pass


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
    with db() as conn:
        conn.execute("UPDATE invite_joins SET left_at=? WHERE guild_id=? AND invited_id=? AND left_at IS NULL",
            (datetime.now(timezone.utc).isoformat(),member.guild.id,member.id))
    row=ensure_guild(member.guild.id)
    if row["leave_channel_id"] and is_active(row):
        ch=member.guild.get_channel(row["leave_channel_id"])
        if isinstance(ch,discord.TextChannel):
            text=row["leave_message"] or "{member} 離開了 {server}，目前剩 {count} 位成員。"
            text=text.replace("{member}",str(member)).replace("{server}",member.guild.name).replace("{count}",str(member.guild.member_count or ""))
            try: await ch.send(f"👋 {text}")
            except discord.Forbidden: pass

@bot.event
async def on_message_delete(message: discord.Message) -> None:
    if message.author.bot or message.guild is None: return
    row=ensure_guild(message.guild.id)
    if not row["delete_log_enabled"] or not is_active(row): return
    with db() as conn:
        conn.execute("INSERT INTO deleted_messages(guild_id,channel_id,author_id,content,deleted_at) VALUES(?,?,?,?,?)",
            (message.guild.id,message.channel.id,message.author.id,(message.content or "")[:1000],datetime.now(timezone.utc).isoformat()))
        conn.execute("DELETE FROM deleted_messages WHERE guild_id=? AND id NOT IN (SELECT id FROM deleted_messages WHERE guild_id=? ORDER BY id DESC LIMIT 200)",(message.guild.id,message.guild.id))
    if row["log_channel_id"]:
        ch=message.guild.get_channel(row["log_channel_id"])
        if isinstance(ch,discord.TextChannel) and ch.id!=message.channel.id:
            try: await ch.send(f"🗑️ 訊息被刪除：{message.author.mention} 在 {message.channel.mention}\n{(message.content or '（無文字）')[:500]}")
            except discord.Forbidden: pass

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
    elif custom_id=="flame_verify":
        if not await require_active(interaction): return
        row=ensure_guild(interaction.guild.id)
        role=interaction.guild.get_role(row["verify_role_id"]) if row["verify_role_id"] else None
        if role is None:
            await interaction.response.send_message("驗證身分組未設定或已被刪除，請找管理員。",ephemeral=True); return
        age=(datetime.now(timezone.utc)-interaction.user.created_at).days
        if age<1:
            await interaction.response.send_message("帳號太新（未滿1天），請明天再驗證，或找管理員協助。",ephemeral=True); return
        if role in interaction.user.roles:
            await interaction.response.send_message("你已經驗證過了 ✅",ephemeral=True); return
        try:
            await interaction.user.add_roles(role,reason="新人驗證")
            await interaction.response.send_message(f"✅ 驗證通過！已給你「{role.name}」身分組。",ephemeral=True)
        except discord.Forbidden:
            await interaction.response.send_message("機器人權限不足，請管理員把機器人身分組拖高一點。",ephemeral=True)
    elif custom_id.startswith("flame_event:"):
        if not await require_active(interaction): return
        _,eid,act=custom_id.split(":"); eid=int(eid)
        with db() as conn:
            ev=conn.execute("SELECT * FROM events WHERE id=? AND guild_id=?",(eid,interaction.guild.id)).fetchone()
            if ev is None or ev["cancelled"]:
                await interaction.response.send_message("這個活動已取消。",ephemeral=True); return
            if act=="join":
                cnt=conn.execute("SELECT COUNT(*) c FROM event_signups WHERE event_id=?",(eid,)).fetchone()["c"]
                already=conn.execute("SELECT 1 FROM event_signups WHERE event_id=? AND user_id=?",(eid,interaction.user.id)).fetchone()
                if not already and ev["capacity"] and cnt>=ev["capacity"]:
                    await interaction.response.send_message("活動已額滿。",ephemeral=True); return
                conn.execute("INSERT OR IGNORE INTO event_signups(event_id,user_id,signed_at) VALUES(?,?,?)",(eid,interaction.user.id,datetime.now(timezone.utc).isoformat()))
                text="🙋 報名成功！"
            else:
                conn.execute("DELETE FROM event_signups WHERE event_id=? AND user_id=?",(eid,interaction.user.id)); text="已取消報名。"
        await refresh_event_message(eid)
        await interaction.response.send_message(text,ephemeral=True)
    elif custom_id.startswith("flame_imgrev:"):
        if not interaction.user.guild_permissions.manage_messages:
            await interaction.response.send_message("只有管理員能審核。",ephemeral=True); return
        _,qid,act=custom_id.split(":"); qid=int(qid)
        with db() as conn:
            q=conn.execute("SELECT * FROM image_review_queue WHERE id=? AND guild_id=? AND done=0",(qid,interaction.guild.id)).fetchone()
            if q: conn.execute("UPDATE image_review_queue SET done=1 WHERE id=?",(qid,))
        if not q:
            await interaction.response.send_message("這張已審核過。",ephemeral=True); return
        if act=="ok":
            ch=interaction.guild.get_channel(q["channel_id"])
            if isinstance(ch,discord.TextChannel):
                await ch.send(f"🖼️ <@{q['author_id']}> {q['content'] or ''}\n{q['image_url']}")
            await interaction.response.send_message("✅ 已通過並發出。",ephemeral=True)
        else:
            await interaction.response.send_message("🚫 已駁回。",ephemeral=True)
    elif custom_id.startswith("flame_trade:"):
        if not await require_active(interaction): return
        _,tid,act=custom_id.split(":"); tid=int(tid)
        with db() as conn:
            t=conn.execute("SELECT * FROM trades WHERE id=? AND guild_id=? AND done=0",(tid,interaction.guild.id)).fetchone()
            if not t: await interaction.response.send_message("交易已結束。",ephemeral=True); return
            if interaction.user.id!=t["to_id"]: await interaction.response.send_message("只有對方能決定。",ephemeral=True); return
            conn.execute("UPDATE trades SET done=1 WHERE id=?",(tid,))
            if act=="ok":
                w=conn.execute("SELECT coins FROM user_wallets WHERE guild_id=? AND user_id=?",(t["guild_id"],t["from_id"])).fetchone()
                if not w or w["coins"]<t["coins"]:
                    await interaction.response.send_message("對方火焰幣不足，交易取消。",ephemeral=True); return
                conn.execute("UPDATE user_wallets SET coins=coins-? WHERE guild_id=? AND user_id=?",(t["coins"],t["guild_id"],t["from_id"]))
                conn.execute("INSERT INTO user_wallets(guild_id,user_id,coins) VALUES(?,?,?) ON CONFLICT(guild_id,user_id) DO UPDATE SET coins=coins+excluded.coins",(t["guild_id"],t["to_id"],t["coins"]))
        await interaction.response.send_message("🤝 交易完成，火焰幣已轉移。" if act=="ok" else "交易已拒絕。")
    elif custom_id.startswith("flame_red:"):
        if not await require_active(interaction): return
        rid=int(custom_id.split(":")[1])
        with db() as conn:
            r=conn.execute("SELECT * FROM red_packets WHERE id=? AND guild_id=?",(rid,interaction.guild.id)).fetchone()
            if not r or r["remaining_parts"]<=0: await interaction.response.send_message("紅包搶完了。",ephemeral=True); return
            if conn.execute("SELECT 1 FROM red_packet_claims WHERE packet_id=? AND user_id=?",(rid,interaction.user.id)).fetchone():
                await interaction.response.send_message("你已搶過這包。",ephemeral=True); return
            if r["remaining_parts"]==1: coins=r["remaining_coins"]
            else: coins=max(1,min(r["remaining_coins"]-r["remaining_parts"]+1,random.randint(1,max(1,r["remaining_coins"]//r["remaining_parts"]*2))))
            conn.execute("INSERT INTO red_packet_claims(packet_id,user_id,coins) VALUES(?,?,?)",(rid,interaction.user.id,coins))
            conn.execute("UPDATE red_packets SET remaining_coins=remaining_coins-?,remaining_parts=remaining_parts-1 WHERE id=?",(coins,rid))
            conn.execute("INSERT INTO user_wallets(guild_id,user_id,coins) VALUES(?,?,?) ON CONFLICT(guild_id,user_id) DO UPDATE SET coins=coins+excluded.coins",(interaction.guild.id,interaction.user.id,coins))
        await interaction.response.send_message(f"🧧 搶到{coins}火焰幣！",ephemeral=True)
    elif custom_id.startswith("flame_anonpoll:"):
        if not await require_active(interaction): return
        _,pid,act=custom_id.split(":"); pid=int(pid)
        with db() as conn:
            poll=conn.execute("SELECT * FROM anon_polls WHERE id=? AND guild_id=?",(pid,interaction.guild.id)).fetchone()
            if not poll: await interaction.response.send_message("找不到投票。",ephemeral=True); return
            opts=json.loads(poll["options"])
            if act=="result":
                counts=[conn.execute("SELECT COUNT(*) c FROM anon_poll_votes WHERE poll_id=? AND choice=?",(pid,i)).fetchone()["c"] for i in range(len(opts))]
                await interaction.response.send_message("🎭 匿名投票結果："+chr(10)+chr(10).join(f"{o}：{c}票" for o,c in zip(opts,counts)),ephemeral=True); return
            conn.execute("INSERT INTO anon_poll_votes(poll_id,user_id,choice) VALUES(?,?,?) ON CONFLICT(poll_id,user_id) DO UPDATE SET choice=excluded.choice",(pid,interaction.user.id,int(act)))
        await interaction.response.send_message("🎭 已匿名投票。",ephemeral=True)
    elif custom_id.startswith("flame_marry:"):
        if not await require_active(interaction): return
        _,from_id,to_id=custom_id.split(":"); from_id=int(from_id); to_id=int(to_id)
        if interaction.user.id!=to_id: await interaction.response.send_message("只有被求婚的人能按。",ephemeral=True); return
        with db() as conn:
            if conn.execute("SELECT 1 FROM marriages WHERE guild_id=? AND (user1 IN (?,?) OR user2 IN (?,?))",(interaction.guild.id,from_id,to_id,from_id,to_id)).fetchone():
                await interaction.response.send_message("其中一人已結婚。",ephemeral=True); return
            conn.execute("INSERT INTO marriages(guild_id,user1,user2,married_at) VALUES(?,?,?,?)",(interaction.guild.id,from_id,to_id,datetime.now(timezone.utc).isoformat()))
            conn.execute("DELETE FROM marriage_proposals WHERE guild_id=? AND from_id=? AND to_id=?",(interaction.guild.id,from_id,to_id))
        await interaction.response.send_message(f"💍 恭喜 <@{from_id}> 和 <@{to_id}> 結婚了！🎉")
    elif custom_id.startswith("flame_mentor:"):
        if not await require_active(interaction): return
        _,mentor_id,student_id=custom_id.split(":"); mentor_id=int(mentor_id); student_id=int(student_id)
        if interaction.user.id!=mentor_id: await interaction.response.send_message("只有師父能按。",ephemeral=True); return
        with db() as conn:
            conn.execute("INSERT INTO mentors(guild_id,mentor_id,student_id) VALUES(?,?,?) ON CONFLICT(guild_id,student_id) DO UPDATE SET mentor_id=excluded.mentor_id",(interaction.guild.id,mentor_id,student_id))
        await interaction.response.send_message(f"🎓 <@{mentor_id}> 收 <@{student_id}> 為徒！")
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
        "`/投票開始` `/組隊開團` `/抽籤` `/寵物領養` `/活動列表`\n"
        "`/生日設定` `/提醒新增` `/匿名建議` `/我的邀請` `/週報預覽`\n\n"
        "**試用與開版**\n"
        "`/試用狀態` 看到期日；`/開版啟用` 輸入序號續費（月費199/季費499/年費1699/買斷2999）\n\n"
        "**新功能分組**（打 `/` 後選組別）\n`/社群` `/活動` `/經濟` `/遊戲` `/生活` `/管理` `/關係` `/休閒` `/設定`\n\n防詐會自動刪除釣魚連結，管理員不受影響。"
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
    # 語音獎勵：進語音計時，離開結算（每10分鐘給幣，每日上限500）
    vkey=(guild.id,member.id)
    was=before.channel is not None; now_in=after.channel is not None
    if now_in and not was:
        voice_join_at[vkey]=datetime.now(timezone.utc)
    elif was and not now_in and vkey in voice_join_at:
        minutes=int((datetime.now(timezone.utc)-voice_join_at.pop(vkey)).total_seconds()//60)
        rate=row["voice_reward_coins"] or 0
        if minutes>=10 and rate>0 and is_active(row):
            day=datetime.now(TAIPEI).strftime("%Y-%m-%d")
            with db() as conn:
                cur=conn.execute("SELECT coins FROM voice_rewards WHERE guild_id=? AND user_id=? AND day=?",(guild.id,member.id,day)).fetchone()
                earned=min((minutes//10)*rate, max(0,500-(cur["coins"] if cur else 0)))
                conn.execute("INSERT INTO voice_rewards(guild_id,user_id,day,minutes,coins) VALUES(?,?,?,?,?) ON CONFLICT(guild_id,user_id,day) DO UPDATE SET minutes=minutes+excluded.minutes,coins=coins+excluded.coins",
                    (guild.id,member.id,day,minutes,earned))
                if earned>0:
                    conn.execute("INSERT INTO user_wallets(guild_id,user_id,coins) VALUES(?,?,?) ON CONFLICT(guild_id,user_id) DO UPDATE SET coins=coins+excluded.coins",(guild.id,member.id,earned))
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


# 新功能分組（Discord 全域斜線指令上限100，子指令分組）
社群_group=app_commands.Group(name="社群",description="驗證、邀請、建議、關係")
活動_group=app_commands.Group(name="活動",description="活動、任務、比賽")
經濟_group=app_commands.Group(name="經濟",description="折扣、拍賣、交易、紅包")
遊戲_group=app_commands.Group(name="遊戲",description="抽卡、小遊戲、寵物、農場")
生活_group=app_commands.Group(name="生活",description="生日、提醒、天氣、新聞")
管理_group=app_commands.Group(name="管理",description="管理員設定")
工具_group=app_commands.Group(name="工具",description="其他工具")
關係_group=app_commands.Group(name="關係",description="婚姻、師徒、好友")
休閒_group=app_commands.Group(name="休閒",description="寵物、農場、釣魚")
設定_group=app_commands.Group(name="設定",description="頻道與通知設定")
for _g in (社群_group,活動_group,經濟_group,遊戲_group,生活_group,管理_group,工具_group,關係_group,休閒_group,設定_group):
    bot.tree.add_command(_g)

# ---------------------------------------------------------------- 新增功能：驗證/邀請/活動/關鍵字/生日/提醒/建議/週報/語音獎勵/抽籤/寵物/刪除紀錄
invite_cache: dict[int, dict[str, int]] = {}
keyword_cooldown: dict[tuple[int,int,str], float] = {}
voice_join_at: dict[tuple[int,int], datetime] = {}

async def cache_invites(guild):
    try:
        invs=await guild.invites()
        invite_cache[guild.id]={i.code:(i.uses or 0) for i in invs}
        with db() as conn:
            for i in invs:
                conn.execute("INSERT INTO invite_snapshot(guild_id,code,uses,inviter_id) VALUES(?,?,?,?) ON CONFLICT(guild_id,code) DO UPDATE SET uses=excluded.uses,inviter_id=excluded.inviter_id",
                    (guild.id,i.code,i.uses or 0,i.inviter.id if i.inviter else None))
    except (discord.Forbidden,discord.HTTPException):
        pass

async def track_invite_join(member):
    guild=member.guild
    try: invs=await guild.invites()
    except (discord.Forbidden,discord.HTTPException): return
    old=invite_cache.get(guild.id,{})
    used=None
    for i in invs:
        if (i.uses or 0)>old.get(i.code,0): used=i; break
    invite_cache[guild.id]={i.code:(i.uses or 0) for i in invs}
    with db() as conn:
        for i in invs:
            conn.execute("INSERT INTO invite_snapshot(guild_id,code,uses,inviter_id) VALUES(?,?,?,?) ON CONFLICT(guild_id,code) DO UPDATE SET uses=excluded.uses,inviter_id=excluded.inviter_id",
                (guild.id,i.code,i.uses or 0,i.inviter.id if i.inviter else None))
        if used and used.inviter and used.inviter.id!=member.id:
            conn.execute("INSERT OR REPLACE INTO invite_joins(guild_id,invited_id,inviter_id,code,joined_at,left_at) VALUES(?,?,?,?,?,NULL)",
                (guild.id,member.id,used.inviter.id,used.code,datetime.now(timezone.utc).isoformat()))

def _event_embed(ev):
    with db() as conn:
        rows=conn.execute("SELECT user_id FROM event_signups WHERE event_id=? ORDER BY signed_at",(ev["id"],)).fetchall()
    names="、".join(f"<@{r['user_id']}>" for r in rows) or "還沒有人報名"
    e=discord.Embed(title=f"📅 活動報名 #{ev['id']} {ev['title']}",description=ev["description"] or "—",color=COLOR)
    e.add_field(name="時間",value=ev["event_time"]); e.add_field(name="名額",value=f"{len(rows)}/{ev['capacity'] if ev['capacity'] else '不限'}")
    e.add_field(name="已報名",value=names[:1000],inline=False); e.set_footer(text=BRAND); return e

async def refresh_event_message(eid):
    with db() as conn: ev=conn.execute("SELECT * FROM events WHERE id=?",(eid,)).fetchone()
    if not ev or not ev["message_id"]: return
    guild=bot.get_guild(ev["guild_id"])
    if not guild: return
    ch=guild.get_channel(ev["channel_id"])
    if not isinstance(ch,discord.TextChannel): return
    try:
        msg=await ch.fetch_message(ev["message_id"]); await msg.edit(embed=_event_embed(ev))
    except discord.HTTPException: pass

def _parse_tw_time(text):
    for fmt in ("%Y-%m-%d %H:%M","%Y/%m/%d %H:%M","%m-%d %H:%M"):
        try:
            dt=datetime.strptime(text.strip(),fmt)
            if dt.year==1900: dt=dt.replace(year=datetime.now(TAIPEI).year)
            return dt.replace(tzinfo=TAIPEI)
        except ValueError: pass
    return None

# 新人驗證
@社群_group.command(name="驗證設定",description="設定新人驗證通過後給的身分組（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def verify_setup(interaction:discord.Interaction,身分組:discord.Role,驗證頻道:discord.TextChannel|None=None):
    if not await require_active(interaction): return
    update_guild(interaction.guild.id,verify_role_id=身分組.id,verify_channel_id=(驗證頻道.id if 驗證頻道 else interaction.channel.id))
    await interaction.response.send_message(f"✅ 驗證設定完成：通過後給「{身分組.name}」。再用 `/驗證面板` 發按鈕。",ephemeral=True)

@社群_group.command(name="驗證面板",description="在目前頻道發新人驗證按鈕（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def verify_panel(interaction:discord.Interaction):
    if not await require_active(interaction): return
    row=ensure_guild(interaction.guild.id)
    if not row["verify_role_id"]:
        await interaction.response.send_message("先用 `/驗證設定` 設定身分組。",ephemeral=True); return
    view=discord.ui.View(timeout=None)
    view.add_item(discord.ui.Button(label="✅ 我要驗證",style=discord.ButtonStyle.success,custom_id="flame_verify"))
    await interaction.channel.send("👋 新人請按下方按鈕完成驗證，通過後會自動給身分組。",view=view)
    await interaction.response.send_message("驗證面板已發出。",ephemeral=True)

# 邀請追蹤
@社群_group.command(name="我的邀請",description="看我邀請了幾個人進來")
async def my_invites(interaction:discord.Interaction):
    if not await require_active(interaction): return
    with db() as conn:
        total=conn.execute("SELECT COUNT(*) c FROM invite_joins WHERE guild_id=? AND inviter_id=?",(interaction.guild.id,interaction.user.id)).fetchone()["c"]
        stayed=conn.execute("SELECT COUNT(*) c FROM invite_joins WHERE guild_id=? AND inviter_id=? AND left_at IS NULL",(interaction.guild.id,interaction.user.id)).fetchone()["c"]
    await interaction.response.send_message(f"📨 你共邀請 {total} 人，目前還在伺服器 {stayed} 人。",ephemeral=True)

@社群_group.command(name="邀請排行",description="邀請人數前10名")
async def invite_rank(interaction:discord.Interaction):
    if not await require_active(interaction): return
    with db() as conn:
        rows=conn.execute("SELECT inviter_id,COUNT(*) c,SUM(left_at IS NULL) s FROM invite_joins WHERE guild_id=? GROUP BY inviter_id ORDER BY s DESC,c DESC LIMIT 10",(interaction.guild.id,)).fetchall()
    text="\n".join(f"{i+1}. <@{r['inviter_id']}>：還在 {r['s']} 人（共邀 {r['c']} 人）" for i,r in enumerate(rows)) or "還沒有邀請紀錄（機器人需要管理伺服器權限才能追蹤邀請連結）。"
    await interaction.response.send_message("📨 **邀請排行**\n"+text,ephemeral=True)

# 活動報名
@活動_group.command(name="活動建立",description="建立活動報名，按鈕報名（管理員）")
@app_commands.describe(時間="台灣時間，例如 2026-12-31 20:00",名額="0=不限")
@app_commands.checks.has_permissions(administrator=True)
async def event_create(interaction:discord.Interaction,標題:str,時間:str,名額:int=0,說明:str=""):
    if not await require_active(interaction): return
    if _parse_tw_time(時間) is None:
        await interaction.response.send_message("時間格式請用 `2026-12-31 20:00`。",ephemeral=True); return
    with db() as conn:
        cur=conn.execute("INSERT INTO events(guild_id,channel_id,title,description,event_time,capacity,host_id,created_at) VALUES(?,?,?,?,?,?,?,?)",
            (interaction.guild.id,interaction.channel.id,標題[:100],說明[:500],時間,max(0,名額),interaction.user.id,datetime.now(timezone.utc).isoformat()))
        eid=cur.lastrowid
        ev=conn.execute("SELECT * FROM events WHERE id=?",(eid,)).fetchone()
    view=discord.ui.View(timeout=None)
    view.add_item(discord.ui.Button(label="🙋 我要報名",style=discord.ButtonStyle.success,custom_id=f"flame_event:{eid}:join"))
    view.add_item(discord.ui.Button(label="取消報名",style=discord.ButtonStyle.secondary,custom_id=f"flame_event:{eid}:leave"))
    msg=await interaction.channel.send(embed=_event_embed(ev),view=view)
    with db() as conn: conn.execute("UPDATE events SET message_id=? WHERE id=?",(msg.id,eid))
    await interaction.response.send_message(f"📅 活動 #{eid} 已建立。",ephemeral=True)

@活動_group.command(name="活動列表",description="看進行中的活動")
async def event_list(interaction:discord.Interaction):
    if not await require_active(interaction): return
    with db() as conn: rows=conn.execute("SELECT * FROM events WHERE guild_id=? AND cancelled=0 ORDER BY id DESC LIMIT 15",(interaction.guild.id,)).fetchall()
    text="\n".join(f"#{r['id']} {r['title']}・{r['event_time']}" for r in rows) or "目前沒有活動。"
    await interaction.response.send_message("📅 **活動列表**\n"+text,ephemeral=True)

@活動_group.command(name="活動名單",description="看某活動報名名單")
async def event_roster(interaction:discord.Interaction,編號:int):
    if not await require_active(interaction): return
    with db() as conn:
        ev=conn.execute("SELECT * FROM events WHERE id=? AND guild_id=?",(編號,interaction.guild.id)).fetchone()
        rows=conn.execute("SELECT user_id FROM event_signups WHERE event_id=? ORDER BY signed_at",(編號,)).fetchall() if ev else []
    if not ev: await interaction.response.send_message("找不到這個活動。",ephemeral=True); return
    await interaction.response.send_message(f"📅 {ev['title']}（{len(rows)}人）\n"+("、".join(f"<@{r['user_id']}>" for r in rows) or "還沒有人報名"),ephemeral=True)

@活動_group.command(name="活動取消",description="取消活動（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def event_cancel(interaction:discord.Interaction,編號:int):
    if not await require_active(interaction): return
    with db() as conn: cur=conn.execute("UPDATE events SET cancelled=1 WHERE id=? AND guild_id=?",(編號,interaction.guild.id))
    await interaction.response.send_message("活動已取消。" if cur.rowcount else "找不到這個活動。",ephemeral=True)

# 關鍵字自動回覆
@管理_group.command(name="關鍵字新增",description="有人說關鍵字就自動回覆（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def keyword_add(interaction:discord.Interaction,關鍵字:str,回覆:str):
    if not await require_active(interaction): return
    with db() as conn:
        conn.execute("INSERT INTO keyword_replies(guild_id,keyword,reply) VALUES(?,?,?) ON CONFLICT(guild_id,keyword) DO UPDATE SET reply=excluded.reply",
            (interaction.guild.id,關鍵字.strip()[:50],回覆[:1000]))
    await interaction.response.send_message(f"💬 已設定：有人說「{關鍵字}」就回覆。",ephemeral=True)

@管理_group.command(name="關鍵字刪除",description="刪除關鍵字自動回覆（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def keyword_del(interaction:discord.Interaction,關鍵字:str):
    if not await require_active(interaction): return
    with db() as conn: cur=conn.execute("DELETE FROM keyword_replies WHERE guild_id=? AND keyword=?",(interaction.guild.id,關鍵字.strip()))
    await interaction.response.send_message("已刪除。" if cur.rowcount else "找不到這個關鍵字。",ephemeral=True)

@管理_group.command(name="關鍵字列表",description="看關鍵字自動回覆（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def keyword_list(interaction:discord.Interaction):
    if not await require_active(interaction): return
    with db() as conn: rows=conn.execute("SELECT keyword,reply FROM keyword_replies WHERE guild_id=? ORDER BY keyword",(interaction.guild.id,)).fetchall()
    text="\n".join(f"「{r['keyword']}」→ {r['reply'][:80]}" for r in rows) or "還沒有設定。"
    await interaction.response.send_message("💬 **關鍵字自動回覆**\n"+text[:1900],ephemeral=True)

# 生日
@生活_group.command(name="生日設定",description="設定你的生日，當天自動祝福")
@app_commands.describe(生日="月-日，例如 05-20")
async def birthday_set(interaction:discord.Interaction,生日:str):
    if not await require_active(interaction): return
    try:
        m,d=生日.replace("/","-").split("-"); m=int(m); d=int(d); datetime(2024,m,d)
    except Exception:
        await interaction.response.send_message("格式請用 `05-20`。",ephemeral=True); return
    with db() as conn:
        conn.execute("INSERT INTO birthdays(guild_id,user_id,month,day) VALUES(?,?,?,?) ON CONFLICT(guild_id,user_id) DO UPDATE SET month=excluded.month,day=excluded.day",
            (interaction.guild.id,interaction.user.id,m,d))
    await interaction.response.send_message(f"🎂 生日已設定：{m}月{d}日。",ephemeral=True)

@生活_group.command(name="生日列表",description="看最近生日成員")
async def birthday_list(interaction:discord.Interaction):
    if not await require_active(interaction): return
    with db() as conn: rows=conn.execute("SELECT * FROM birthdays WHERE guild_id=? ORDER BY month,day",(interaction.guild.id,)).fetchall()
    text="\n".join(f"{r['month']}月{r['day']}日 <@{r['user_id']}>" for r in rows[:30]) or "還沒有人設定生日。"
    await interaction.response.send_message("🎂 **生日列表**\n"+text,ephemeral=True)

@生活_group.command(name="生日頻道設定",description="生日祝福要發到哪個頻道（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def birthday_channel(interaction:discord.Interaction,頻道:discord.TextChannel):
    if not await require_active(interaction): return
    update_guild(interaction.guild.id,birthday_channel_id=頻道.id)
    await interaction.response.send_message(f"🎂 生日祝福會發到 {頻道.mention}（每天早上9點）。",ephemeral=True)

# 個人提醒
@生活_group.command(name="提醒新增",description="到時間私訊提醒你")
@app_commands.describe(時間="台灣時間，例如 2026-12-31 20:00")
async def reminder_add(interaction:discord.Interaction,時間:str,內容:str):
    if not await require_active(interaction): return
    dt=_parse_tw_time(時間)
    if dt is None or dt<=datetime.now(TAIPEI):
        await interaction.response.send_message("時間要填未來，格式 `2026-12-31 20:00`。",ephemeral=True); return
    with db() as conn:
        cur=conn.execute("INSERT INTO reminders(guild_id,user_id,channel_id,content,remind_at) VALUES(?,?,?,?,?)",
            (interaction.guild.id,interaction.user.id,interaction.channel.id,內容[:500],dt.astimezone(timezone.utc).isoformat()))
    await interaction.response.send_message(f"⏰ 提醒 #{cur.lastrowid} 已設定：{時間} {內容}",ephemeral=True)

@生活_group.command(name="提醒列表",description="看我的提醒")
async def reminder_list(interaction:discord.Interaction):
    if not await require_active(interaction): return
    with db() as conn: rows=conn.execute("SELECT * FROM reminders WHERE guild_id=? AND user_id=? AND sent=0 ORDER BY remind_at LIMIT 20",(interaction.guild.id,interaction.user.id)).fetchall()
    text="\n".join(f"#{r['id']} {datetime.fromisoformat(r['remind_at']).astimezone(TAIPEI).strftime('%Y-%m-%d %H:%M')} {r['content']}" for r in rows) or "沒有待提醒事項。"
    await interaction.response.send_message("⏰ **我的提醒**\n"+text,ephemeral=True)

@生活_group.command(name="提醒刪除",description="刪除我的提醒")
async def reminder_del(interaction:discord.Interaction,編號:int):
    if not await require_active(interaction): return
    with db() as conn: cur=conn.execute("DELETE FROM reminders WHERE id=? AND guild_id=? AND user_id=?",(編號,interaction.guild.id,interaction.user.id))
    await interaction.response.send_message("已刪除。" if cur.rowcount else "找不到這個提醒。",ephemeral=True)

# 匿名建議箱
@社群_group.command(name="建議箱設定",description="匿名建議要送到哪個頻道（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def suggestion_setup(interaction:discord.Interaction,頻道:discord.TextChannel):
    if not await require_active(interaction): return
    update_guild(interaction.guild.id,suggestion_channel_id=頻道.id)
    await interaction.response.send_message(f"📮 匿名建議會送到 {頻道.mention}，不會顯示是誰寫的。",ephemeral=True)

@社群_group.command(name="匿名建議",description="匿名給伺服器建議，不會顯示你的名字")
async def suggestion_send(interaction:discord.Interaction,內容:str):
    if not await require_active(interaction): return
    row=ensure_guild(interaction.guild.id)
    with db() as conn:
        cur=conn.execute("INSERT INTO suggestions(guild_id,user_id,content,created_at) VALUES(?,?,?,?)",
            (interaction.guild.id,interaction.user.id,內容[:1000],datetime.now(timezone.utc).isoformat()))
        sid=cur.lastrowid
    ch=interaction.guild.get_channel(row["suggestion_channel_id"]) if row["suggestion_channel_id"] else None
    if isinstance(ch,discord.TextChannel):
        e=discord.Embed(title=f"📮 匿名建議 #{sid}",description=內容[:1000],color=COLOR); e.set_footer(text=BRAND)
        try: await ch.send(embed=e)
        except discord.Forbidden: pass
    await interaction.response.send_message("📮 已匿名送出，謝謝你的建議！",ephemeral=True)

@社群_group.command(name="建議列表",description="看最近匿名建議（管理員，不顯示作者）")
@app_commands.checks.has_permissions(administrator=True)
async def suggestion_list(interaction:discord.Interaction):
    if not await require_active(interaction): return
    with db() as conn: rows=conn.execute("SELECT id,content,created_at FROM suggestions WHERE guild_id=? ORDER BY id DESC LIMIT 15",(interaction.guild.id,)).fetchall()
    text="\n".join(f"#{r['id']} {r['created_at'][:10]} {r['content'][:100]}" for r in rows) or "還沒有建議。"
    await interaction.response.send_message("📮 **匿名建議**\n"+text[:1900],ephemeral=True)

# 伺服器週報
def _weekly_text(guild):
    since=(datetime.now(timezone.utc)-timedelta(days=7)).isoformat()
    with db() as conn:
        msgs=conn.execute("SELECT COALESCE(SUM(count),0) c FROM message_stats WHERE guild_id=? AND day>=date('now','-7 days')",(guild.id,)).fetchone()["c"]
        joins=conn.execute("SELECT COUNT(*) c FROM invite_joins WHERE guild_id=? AND joined_at>=?",(guild.id,since)).fetchone()["c"]
        top=conn.execute("SELECT user_id,xp FROM user_levels WHERE guild_id=? ORDER BY xp DESC LIMIT 3",(guild.id,)).fetchall()
        events=conn.execute("SELECT COUNT(*) c FROM events WHERE guild_id=? AND cancelled=0 AND created_at>=?",(guild.id,since)).fetchone()["c"]
    top_text="、".join(f"<@{r['user_id']}>" for r in top) or "—"
    return (f"📊 **{guild.name} 伺服器週報**\n目前成員：{guild.member_count or 0} 人\n"
            f"近7天訊息：{msgs} 則\n近7天新成員（邀請追蹤）：{joins} 人\n近7天新活動：{events} 個\n等級前三：{top_text}")

@設定_group.command(name="週報設定",description="每週一早上9點自動發伺服器週報（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def weekly_setup(interaction:discord.Interaction,頻道:discord.TextChannel):
    if not await require_active(interaction): return
    update_guild(interaction.guild.id,weekly_channel_id=頻道.id,weekly_enabled=1)
    await interaction.response.send_message(f"📊 週報會每週一早上9點發到 {頻道.mention}。",ephemeral=True)

@設定_group.command(name="週報預覽",description="現在看一次伺服器週報")
async def weekly_preview(interaction:discord.Interaction):
    if not await require_active(interaction): return
    await interaction.response.send_message(_weekly_text(interaction.guild),ephemeral=True)

# 語音獎勵
@設定_group.command(name="語音獎勵設定",description="待語音每10分鐘給多少火焰幣（管理員，0=關閉）")
@app_commands.checks.has_permissions(administrator=True)
async def voice_reward_setup(interaction:discord.Interaction,每10分鐘幣:int):
    if not await require_active(interaction): return
    update_guild(interaction.guild.id,voice_reward_coins=max(0,min(1000,每10分鐘幣)))
    await interaction.response.send_message(f"🔊 語音獎勵：每待滿10分鐘給 {max(0,每10分鐘幣)} 火焰幣（每天上限500）。" if 每10分鐘幣>0 else "🔊 語音獎勵已關閉。",ephemeral=True)

@設定_group.command(name="語音獎勵查詢",description="看我累積語音時間與獎勵")
async def voice_reward_query(interaction:discord.Interaction):
    if not await require_active(interaction): return
    with db() as conn: r=conn.execute("SELECT COALESCE(SUM(minutes),0) m,COALESCE(SUM(coins),0) c FROM voice_rewards WHERE guild_id=? AND user_id=?",(interaction.guild.id,interaction.user.id)).fetchone()
    await interaction.response.send_message(f"🔊 你累積語音 {r['m']} 分鐘，共領 {r['c']} 火焰幣。",ephemeral=True)

# 抽籤小遊戲
FORTUNES=[("大吉","今天運氣爆棚，做什麼都順！"),("中吉","好運在路上，穩穩來。"),("小吉","小有收穫，別貪心。"),("吉","平平順順就是福。"),("末吉","先休息一下，好運晚點到。"),("凶","今天低調一點，別衝動。")]
@休閒_group.command(name="抽籤",description="每日抽籤看運勢，每天一次")
async def fortune(interaction:discord.Interaction):
    if not await require_active(interaction): return
    today=datetime.now(TAIPEI).strftime("%Y-%m-%d")
    with db() as conn:
        old=conn.execute("SELECT result FROM fortune_draws WHERE guild_id=? AND user_id=? AND day=?",(interaction.guild.id,interaction.user.id,today)).fetchone()
        if old:
            await interaction.response.send_message(f"🎋 你今天已抽過：**{old['result']}**，明天再來。",ephemeral=True); return
        name,text=random.choice(FORTUNES)
        conn.execute("INSERT INTO fortune_draws(guild_id,user_id,day,result) VALUES(?,?,?,?)",(interaction.guild.id,interaction.user.id,today,name))
    await interaction.response.send_message(f"🎋 {interaction.user.mention} 今日籤運：**{name}**\n{text}")

# 寵物養成
PET_KINDS={"火焰貓":"🐱","火焰狗":"🐶","小火龍":"🐲","火焰鳥":"🐦","小狐狸":"🦊"}
def _pet_row(guild_id,user_id):
    with db() as conn: return conn.execute("SELECT * FROM pets WHERE guild_id=? AND user_id=?",(guild_id,user_id)).fetchone()
def _pet_text(p):
    lvl=1+p["exp"]//100
    return f"{PET_KINDS.get(p['kind'],'🐾')} **{p['name']}**（{p['kind']}）Lv.{lvl}\n經驗 {p['exp']}・飽食 {p['hunger']}/100・心情 {p['mood']}/100・親密度 {p['bond']}"
@休閒_group.command(name="寵物領養",description="領養一隻寵物陪你")
@app_commands.choices(種類=[app_commands.Choice(name=k,value=k) for k in PET_KINDS])
async def pet_adopt(interaction:discord.Interaction,種類:app_commands.Choice[str],名字:str):
    if not await require_active(interaction): return
    if _pet_row(interaction.guild.id,interaction.user.id):
        await interaction.response.send_message("你已經有寵物了，用 `/寵物狀態` 看牠。",ephemeral=True); return
    with db() as conn:
        conn.execute("INSERT INTO pets(guild_id,user_id,kind,name,adopted_at) VALUES(?,?,?,?,?)",
            (interaction.guild.id,interaction.user.id,種類.value,名字[:20],datetime.now(timezone.utc).isoformat()))
    await interaction.response.send_message(f"🎉 領養成功！{_pet_text(_pet_row(interaction.guild.id,interaction.user.id))}")

@休閒_group.command(name="寵物狀態",description="看我的寵物")
async def pet_status(interaction:discord.Interaction):
    if not await require_active(interaction): return
    p=_pet_row(interaction.guild.id,interaction.user.id)
    await interaction.response.send_message(_pet_text(p) if p else "你還沒有寵物，用 `/寵物領養` 領一隻。",ephemeral=True)

@休閒_group.command(name="寵物餵食",description="花10火焰幣餵寵物")
async def pet_feed(interaction:discord.Interaction):
    if not await require_active(interaction): return
    p=_pet_row(interaction.guild.id,interaction.user.id)
    if not p: await interaction.response.send_message("先用 `/寵物領養`。",ephemeral=True); return
    w=wallet_row(interaction.guild.id,interaction.user.id)
    if w["coins"]<10: await interaction.response.send_message("火焰幣不足，先 `/簽到` 領幣。",ephemeral=True); return
    with db() as conn:
        conn.execute("UPDATE user_wallets SET coins=coins-10 WHERE guild_id=? AND user_id=?",(interaction.guild.id,interaction.user.id))
        conn.execute("UPDATE pets SET hunger=MIN(100,hunger+30),exp=exp+10,bond=bond+2 WHERE guild_id=? AND user_id=?",(interaction.guild.id,interaction.user.id))
    await interaction.response.send_message("🍖 餵好了！\n"+_pet_text(_pet_row(interaction.guild.id,interaction.user.id)),ephemeral=True)

@休閒_group.command(name="寵物玩耍",description="陪寵物玩，增加心情與經驗")
async def pet_play(interaction:discord.Interaction):
    if not await require_active(interaction): return
    p=_pet_row(interaction.guild.id,interaction.user.id)
    if not p: await interaction.response.send_message("先用 `/寵物領養`。",ephemeral=True); return
    if p["hunger"]<10: await interaction.response.send_message("牠太餓了，先 `/寵物餵食`。",ephemeral=True); return
    with db() as conn:
        conn.execute("UPDATE pets SET mood=MIN(100,mood+25),hunger=MAX(0,hunger-10),exp=exp+15,bond=bond+3 WHERE guild_id=? AND user_id=?",(interaction.guild.id,interaction.user.id))
    await interaction.response.send_message("🎾 玩得很開心！\n"+_pet_text(_pet_row(interaction.guild.id,interaction.user.id)),ephemeral=True)

@休閒_group.command(name="寵物排行",description="寵物經驗前10名")
async def pet_rank(interaction:discord.Interaction):
    if not await require_active(interaction): return
    with db() as conn: rows=conn.execute("SELECT * FROM pets WHERE guild_id=? ORDER BY exp DESC LIMIT 10",(interaction.guild.id,)).fetchall()
    text="\n".join(f"{i+1}. <@{r['user_id']}> 的{PET_KINDS.get(r['kind'],'🐾')}{r['name']}・經驗 {r['exp']}" for i,r in enumerate(rows)) or "還沒有人領養寵物。"
    await interaction.response.send_message("🐾 **寵物排行**\n"+text,ephemeral=True)

# 刪除紀錄
@管理_group.command(name="刪除紀錄開關",description="開啟或關閉訊息刪除紀錄（管理員）")
@app_commands.choices(動作=[app_commands.Choice(name="開啟",value=1),app_commands.Choice(name="關閉",value=0)])
@app_commands.checks.has_permissions(administrator=True)
async def delete_log_toggle(interaction:discord.Interaction,動作:app_commands.Choice[int]):
    if not await require_active(interaction): return
    update_guild(interaction.guild.id,delete_log_enabled=動作.value)
    await interaction.response.send_message("🗑️ 刪除紀錄已開啟，用 `/刪除紀錄` 查詢（紀錄頻道有設定的話也會同步發送）。" if 動作.value else "🗑️ 刪除紀錄已關閉。",ephemeral=True)

@管理_group.command(name="刪除紀錄",description="看最近被刪除的訊息（管理員）")
@app_commands.checks.has_permissions(manage_messages=True)
async def delete_log_list(interaction:discord.Interaction):
    if not await require_active(interaction): return
    with db() as conn: rows=conn.execute("SELECT * FROM deleted_messages WHERE guild_id=? ORDER BY id DESC LIMIT 15",(interaction.guild.id,)).fetchall()
    text="\n".join(f"{r['deleted_at'][:16].replace('T',' ')} <#{r['channel_id']}> <@{r['author_id']}>：{(r['content'] or '（無文字/附件）')[:80]}" for r in rows) or "還沒有刪除紀錄（先用 `/刪除紀錄開關` 開啟；機器人上線前刪的訊息查不到）。"
    await interaction.response.send_message("🗑️ **最近刪除紀錄**\n"+text[:1900],ephemeral=True)


# ---------------------------------------------------------------- 第二批功能
spam_track: dict[tuple[int,int], list] = {}
TRANSLATE_DICT={"你好":"Hello","謝謝":"Thank you","早安":"Good morning","晚安":"Good night","歡迎":"Welcome","恭喜":"Congratulations","加油":"Keep going!","辛苦了":"Thanks for your hard work","不好意思":"Excuse me / Sorry","沒問題":"No problem","hello":"你好","thank you":"謝謝","welcome":"歡迎","good morning":"早安","good night":"晚安","congratulations":"恭喜"}

def _guild_whitelist(guild_id):
    with db() as conn: return {r["domain"] for r in conn.execute("SELECT domain FROM link_whitelist WHERE guild_id=?",(guild_id,)).fetchall()}

async def make_welcome_card(member):
    try:
        from PIL import Image, ImageDraw, ImageFont
        import io as _io
        img=Image.new("RGB",(900,320),(13,10,6)); d=ImageDraw.Draw(img)
        d.rectangle([8,8,892,312],outline=(217,164,65),width=4)
        def font(sz):
            for fp in ("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf","/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf"):
                try: return ImageFont.truetype(fp,sz)
                except Exception: pass
            return ImageFont.load_default()
        d.text((300,60),"WELCOME",fill=(246,210,122),font=font(64))
        d.text((300,150),str(member.display_name)[:24],fill=(245,230,200),font=font(40))
        d.text((300,215),str(member.guild.name)[:30],fill=(200,170,120),font=font(30))
        try:
            async with aiohttp.ClientSession() as sess:
                async with sess.get(str(member.display_avatar.url)) as resp:
                    if resp.status==200:
                        av=Image.open(_io.BytesIO(await resp.read())).convert("RGB").resize((200,200))
                        mask=Image.new("L",(200,200),0); ImageDraw.Draw(mask).ellipse([0,0,200,200],fill=255)
                        img.paste(av,(60,60),mask)
        except Exception: pass
        buf=_io.BytesIO(); img.save(buf,format="PNG"); buf.seek(0)
        return discord.File(buf,filename="welcome.png")
    except Exception:
        return None

# 歡迎卡 / 離開通知
@設定_group.command(name="歡迎卡開關",description="新成員加入時發黑金歡迎卡圖片（管理員）")
@app_commands.choices(動作=[app_commands.Choice(name="開啟",value=1),app_commands.Choice(name="關閉",value=0)])
@app_commands.checks.has_permissions(administrator=True)
async def welcome_card_toggle(interaction:discord.Interaction,動作:app_commands.Choice[int]):
    if not await require_active(interaction): return
    update_guild(interaction.guild.id,welcome_card_enabled=動作.value)
    await interaction.response.send_message("🎉 歡迎卡已開啟（發在迎賓頻道）。" if 動作.value else "歡迎卡已關閉。",ephemeral=True)

@設定_group.command(name="歡迎卡預覽",description="預覽你的歡迎卡")
async def welcome_card_preview(interaction:discord.Interaction):
    if not await require_active(interaction): return
    await interaction.response.defer(ephemeral=True)
    f=await make_welcome_card(interaction.user)
    if f: await interaction.followup.send("🎉 歡迎卡預覽：",file=f,ephemeral=True)
    else: await interaction.followup.send("歡迎卡產生失敗（圖片元件未就緒）。",ephemeral=True)

@設定_group.command(name="離開通知設定",description="成員離開時通知到哪個頻道（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def leave_setup(interaction:discord.Interaction,頻道:discord.TextChannel,文字:str=""):
    if not await require_active(interaction): return
    update_guild(interaction.guild.id,leave_channel_id=頻道.id,leave_message=(文字 or None))
    await interaction.response.send_message(f"👋 離開通知會發到 {頻道.mention}。可用 {{member}} {{server}} {{count}}。",ephemeral=True)

# 身分組到期
@管理_group.command(name="身分組限時給予",description="給成員限時身分組，到期自動收回（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def temp_role_give(interaction:discord.Interaction,成員:discord.Member,身分組:discord.Role,天數:int):
    if not await require_active(interaction): return
    if 天數<1 or 天數>3650: await interaction.response.send_message("天數請填1到3650。",ephemeral=True); return
    try: await 成員.add_roles(身分組,reason="限時身分組")
    except discord.Forbidden: await interaction.response.send_message("給不了：機器人身分組要比該身分組高。",ephemeral=True); return
    exp=datetime.now(timezone.utc)+timedelta(days=天數)
    with db() as conn:
        conn.execute("INSERT INTO temp_roles(guild_id,user_id,role_id,expires_at) VALUES(?,?,?,?) ON CONFLICT(guild_id,user_id,role_id) DO UPDATE SET expires_at=excluded.expires_at,done=0",
            (interaction.guild.id,成員.id,身分組.id,exp.isoformat()))
    await interaction.response.send_message(f"⏳ 已給 {成員.mention}「{身分組.name}」{天數}天，到期自動收回。",ephemeral=True)

@管理_group.command(name="身分組到期列表",description="看限時身分組到期清單（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def temp_role_list(interaction:discord.Interaction):
    if not await require_active(interaction): return
    with db() as conn: rows=conn.execute("SELECT * FROM temp_roles WHERE guild_id=? AND done=0 ORDER BY expires_at LIMIT 20",(interaction.guild.id,)).fetchall()
    text="\n".join(f"<@{r['user_id']}> <@&{r['role_id']}> 到期 {datetime.fromisoformat(r['expires_at']).astimezone(TAIPEI).strftime('%Y-%m-%d %H:%M')}" for r in rows) or "沒有限時身分組。"
    await interaction.response.send_message("⏳ **身分組到期**\n"+text,ephemeral=True)

# 慢速模式
@管理_group.command(name="慢速模式",description="設定目前頻道慢速模式秒數，0=關閉（管理員）")
@app_commands.checks.has_permissions(manage_channels=True)
async def slowmode_cmd(interaction:discord.Interaction,秒數:int):
    if not await require_active(interaction): return
    if not isinstance(interaction.channel,discord.TextChannel): await interaction.response.send_message("只能在文字頻道用。",ephemeral=True); return
    try: await interaction.channel.edit(slowmode_delay=max(0,min(21600,秒數)),reason="慢速模式")
    except discord.Forbidden: await interaction.response.send_message("機器人缺管理頻道權限。",ephemeral=True); return
    await interaction.response.send_message(f"🐢 慢速模式：{'關閉' if 秒數<=0 else f'每人每 {秒數} 秒一則'}。",ephemeral=True)

# 投票抽獎合併
@活動_group.command(name="投票抽獎",description="先投票，結束後從投票者抽獎（管理員）")
@app_commands.describe(選項="用｜分隔，最多5個")
@app_commands.checks.has_permissions(administrator=True)
async def poll_giveaway(interaction:discord.Interaction,問題:str,獎品:str,選項:str,分鐘:int=60):
    if not await require_active(interaction): return
    opts=[o.strip() for o in 選項.replace("|","｜").split("｜") if o.strip()][:5]
    if len(opts)<2: await interaction.response.send_message("至少2個選項，用｜分隔。",ephemeral=True); return
    ends=datetime.now(timezone.utc)+timedelta(minutes=max(1,分鐘))
    with db() as conn:
        cur=conn.execute("INSERT INTO polls(guild_id,channel_id,question,options,ends_at,creator_id) VALUES(?,?,?,?,?,?)",
            (interaction.guild.id,interaction.channel.id,問題,json.dumps(opts,ensure_ascii=False),ends.isoformat(),interaction.user.id))
        pid=cur.lastrowid
        conn.execute("INSERT INTO poll_giveaways(poll_id,guild_id,prize,ends_at) VALUES(?,?,?,?)",(pid,interaction.guild.id,獎品,ends.isoformat()))
    view=discord.ui.View(timeout=None)
    for i,o in enumerate(opts): view.add_item(discord.ui.Button(label=o[:80],style=discord.ButtonStyle.primary,custom_id=f"flame_poll:{pid}:{i}"))
    msg=await interaction.channel.send(f"🗳️🎁 **投票抽獎**：{問題}\n獎品：{獎品}，{分鐘}分鐘後從投票者抽出一位。",view=view)
    with db() as conn: conn.execute("UPDATE polls SET message_id=? WHERE id=?",(msg.id,pid))
    await interaction.response.send_message(f"投票抽獎 #{pid} 已開始。",ephemeral=True)

# 問答機器人
@管理_group.command(name="問答新增",description="新增問答，有人問就自動回答（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def qa_add(interaction:discord.Interaction,問題關鍵字:str,答案:str):
    if not await require_active(interaction): return
    with db() as conn:
        conn.execute("INSERT INTO qa_pairs(guild_id,keyword,answer) VALUES(?,?,?) ON CONFLICT(guild_id,keyword) DO UPDATE SET answer=excluded.answer",
            (interaction.guild.id,問題關鍵字.strip()[:80],答案[:1000]))
    await interaction.response.send_message("🤖 問答已新增，也可用 `/問答查詢` 查詢。",ephemeral=True)

@管理_group.command(name="問答查詢",description="問機器人問題")
async def qa_ask(interaction:discord.Interaction,問題:str):
    if not await require_active(interaction): return
    with db() as conn: rows=conn.execute("SELECT keyword,answer FROM qa_pairs WHERE guild_id=?",(interaction.guild.id,)).fetchall()
    for r in rows:
        if r["keyword"].lower() in 問題.lower():
            await interaction.response.send_message(f"🤖 {r['answer']}"); return
    await interaction.response.send_message("🤖 我還不會這題，請管理員用 `/問答新增` 教我。",ephemeral=True)

@管理_group.command(name="問答列表",description="看問答清單（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def qa_list(interaction:discord.Interaction):
    if not await require_active(interaction): return
    with db() as conn: rows=conn.execute("SELECT keyword,answer FROM qa_pairs WHERE guild_id=? ORDER BY keyword",(interaction.guild.id,)).fetchall()
    text="\n".join(f"「{r['keyword']}」→ {r['answer'][:80]}" for r in rows) or "還沒有問答。"
    await interaction.response.send_message("🤖 **問答清單**\n"+text[:1900],ephemeral=True)

@管理_group.command(name="問答刪除",description="刪除問答（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def qa_del(interaction:discord.Interaction,問題關鍵字:str):
    if not await require_active(interaction): return
    with db() as conn: cur=conn.execute("DELETE FROM qa_pairs WHERE guild_id=? AND keyword=?",(interaction.guild.id,問題關鍵字.strip()))
    await interaction.response.send_message("已刪除。" if cur.rowcount else "找不到。",ephemeral=True)

# 遊戲戰績（手動登記）
@遊戲_group.command(name="戰績登記",description="手動登記遊戲戰績")
async def record_add(interaction:discord.Interaction,遊戲:str,勝:int,敗:int,備註:str=""):
    if not await require_active(interaction): return
    with db() as conn:
        conn.execute("INSERT INTO game_records(guild_id,user_id,game,wins,losses,note,updated_at) VALUES(?,?,?,?,?,?,?) ON CONFLICT(guild_id,user_id,game) DO UPDATE SET wins=excluded.wins,losses=excluded.losses,note=excluded.note,updated_at=excluded.updated_at",
            (interaction.guild.id,interaction.user.id,遊戲[:50],max(0,勝),max(0,敗),備註[:200],datetime.now(timezone.utc).isoformat()))
    total=max(0,勝)+max(0,敗); rate=f"{勝/total*100:.1f}%" if total else "—"
    await interaction.response.send_message(f"🎮 {遊戲} 戰績已登記：{勝}勝{敗}敗，勝率 {rate}。",ephemeral=True)

@遊戲_group.command(name="戰績查詢",description="查詢自己或成員戰績")
async def record_query(interaction:discord.Interaction,成員:discord.Member|None=None):
    if not await require_active(interaction): return
    target=成員 or interaction.user
    with db() as conn: rows=conn.execute("SELECT * FROM game_records WHERE guild_id=? AND user_id=? ORDER BY game",(interaction.guild.id,target.id)).fetchall()
    lines=[]
    for r in rows:
        t=r["wins"]+r["losses"]; lines.append(f"{r['game']}：{r['wins']}勝{r['losses']}敗（勝率 {r['wins']/t*100:.1f}%）{r['note']}" if t else f"{r['game']}：尚無勝敗")
    await interaction.response.send_message(f"🎮 {target.mention} 戰績\n"+("\n".join(lines) or "還沒有登記，用 `/戰績登記`。"),ephemeral=True)

@遊戲_group.command(name="戰績排行",description="某遊戲勝場排行")
async def record_rank(interaction:discord.Interaction,遊戲:str):
    if not await require_active(interaction): return
    with db() as conn: rows=conn.execute("SELECT * FROM game_records WHERE guild_id=? AND game=? ORDER BY wins DESC LIMIT 10",(interaction.guild.id,遊戲)).fetchall()
    text="\n".join(f"{i+1}. <@{r['user_id']}> {r['wins']}勝{r['losses']}敗" for i,r in enumerate(rows)) or "還沒有人登記這款遊戲。"
    await interaction.response.send_message(f"🎮 **{遊戲} 戰績排行**\n"+text,ephemeral=True)

# 血盟分寶 / 團本連動說明
@設定_group.command(name="分寶通知說明",description="血盟分寶開單/競拍/結單通知到DC的設定說明")
async def fenbao_help(interaction:discord.Interaction):
    await interaction.response.send_message(
        "🔥 **血盟分寶通知連動**\n1. 在要接收通知的頻道：頻道設定 → 整合 → Webhook → 新增，複製網址。\n"
        "2. 到火焰分寶網站的血盟設定，貼上 Webhook 網址並儲存。\n3. 之後開單、正在競拍、結單會自動通知到這個頻道，卡片可點進網站。\n"
        "⚠️ Webhook 網址不要公開貼在聊天裡，洩漏就到頻道設定刪除重建。",ephemeral=True)

@設定_group.command(name="團本提醒說明",description="公會團本排班提醒連動設定說明")
async def raid_help(interaction:discord.Interaction):
    await interaction.response.send_message(
        "⚔️ **團本排班提醒連動**\n1. 在提醒頻道建 Webhook 並複製網址（頻道設定 → 整合 → Webhook）。\n"
        "2. 到公會團本排班表網站的公會設定貼上。\n3. 開團、集合提醒會自動發到頻道並附網站連結。\n"
        "也可以直接在DC用 `/活動建立` 開報名、`/提醒新增` 設定個人提醒。",ephemeral=True)

# 每日任務 / 成就
DAILY_TASKS=[("簽到一次","checkin",20),("抽籤一次","fortune",10),("餵寵物或陪寵物玩","pet",15),("在伺服器聊天","chat",10)]
@活動_group.command(name="每日任務",description="看今天的每日任務與獎勵")
async def daily_tasks(interaction:discord.Interaction):
    if not await require_active(interaction): return
    today=datetime.now(TAIPEI).strftime("%Y-%m-%d")
    with db() as conn: done={r["task_key"] for r in conn.execute("SELECT task_key FROM daily_task_done WHERE guild_id=? AND user_id=? AND day=?",(interaction.guild.id,interaction.user.id,today)).fetchall()}
    lines=[f"{'✅' if k in done else '⬜'} {name}（獎勵 {coins} 幣）" for name,k,coins in DAILY_TASKS]
    await interaction.response.send_message("📋 **每日任務**（完成後用 `/每日任務領獎`）\n"+"\n".join(lines),ephemeral=True)

def _task_done_today(guild_id,user_id,key):
    today=datetime.now(TAIPEI).strftime("%Y-%m-%d")
    with db() as conn:
        if key=="checkin":
            r=conn.execute("SELECT last_checkin FROM user_wallets WHERE guild_id=? AND user_id=?",(guild_id,user_id)).fetchone()
            return bool(r and r["last_checkin"]==today)
        if key=="fortune":
            return bool(conn.execute("SELECT 1 FROM fortune_draws WHERE guild_id=? AND user_id=? AND day=?",(guild_id,user_id,today)).fetchone())
        if key=="pet":
            return bool(conn.execute("SELECT 1 FROM pets WHERE guild_id=? AND user_id=?",(guild_id,user_id)).fetchone())
        if key=="chat":
            return bool(conn.execute("SELECT 1 FROM message_stats WHERE guild_id=? AND day=? AND count>0",(guild_id,today)).fetchone())
    return False

@活動_group.command(name="每日任務領獎",description="領取已完成每日任務的火焰幣")
async def daily_claim(interaction:discord.Interaction):
    if not await require_active(interaction): return
    today=datetime.now(TAIPEI).strftime("%Y-%m-%d"); total=0; got=[]
    with db() as conn:
        for name,key,coins in DAILY_TASKS:
            if conn.execute("SELECT 1 FROM daily_task_done WHERE guild_id=? AND user_id=? AND day=? AND task_key=?",(interaction.guild.id,interaction.user.id,today,key)).fetchone(): continue
            if _task_done_today(interaction.guild.id,interaction.user.id,key):
                conn.execute("INSERT INTO daily_task_done(guild_id,user_id,day,task_key) VALUES(?,?,?,?)",(interaction.guild.id,interaction.user.id,today,key))
                total+=coins; got.append(name)
        if total:
            conn.execute("INSERT INTO user_wallets(guild_id,user_id,coins) VALUES(?,?,?) ON CONFLICT(guild_id,user_id) DO UPDATE SET coins=coins+excluded.coins",(interaction.guild.id,interaction.user.id,total))
    await interaction.response.send_message(f"🎁 領到 {total} 火焰幣（{'、'.join(got)}）。" if total else "還沒有可領的任務，先完成 `/每日任務` 裡的項目。",ephemeral=True)

ACHIEVEMENTS=[("初來乍到","簽到1次"),("火焰常客","連續簽到7天"),("小有積蓄","火焰幣達500"),("等級新星","等級達5"),("寵物主人","領養寵物"),("邀請達人","邀請3人還在伺服器")]
@活動_group.command(name="成就徽章",description="看我的成就徽章")
async def achievements(interaction:discord.Interaction):
    if not await require_active(interaction): return
    gid,uid=interaction.guild.id,interaction.user.id
    w=wallet_row(gid,uid)
    with db() as conn:
        xp=conn.execute("SELECT xp FROM user_levels WHERE guild_id=? AND user_id=?",(gid,uid)).fetchone()
        pet=conn.execute("SELECT 1 FROM pets WHERE guild_id=? AND user_id=?",(gid,uid)).fetchone()
        inv=conn.execute("SELECT COUNT(*) c FROM invite_joins WHERE guild_id=? AND inviter_id=? AND left_at IS NULL",(gid,uid)).fetchone()["c"]
    checks=[bool(w["last_checkin"]),w["streak"]>=7,w["coins"]>=500,level_of(xp["xp"] if xp else 0)>=5,bool(pet),inv>=3]
    lines=[f"{'🏅' if ok else '⬜'} {name}：{desc}" for (name,desc),ok in zip(ACHIEVEMENTS,checks)]
    await interaction.response.send_message("🏅 **成就徽章**\n"+"\n".join(lines),ephemeral=True)

# 商店折扣碼 / 點數兌換
@經濟_group.command(name="折扣碼新增",description="新增商店折扣碼（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def discount_add(interaction:discord.Interaction,代碼:str,折扣百分比:int,可用次數:int=100):
    if not await require_active(interaction): return
    if not 1<=折扣百分比<=90: await interaction.response.send_message("折扣請填1到90。",ephemeral=True); return
    with db() as conn:
        conn.execute("INSERT INTO discount_codes(guild_id,code,percent,uses_left) VALUES(?,?,?,?) ON CONFLICT(guild_id,code) DO UPDATE SET percent=excluded.percent,uses_left=excluded.uses_left",
            (interaction.guild.id,代碼.strip().upper()[:30],折扣百分比,max(1,可用次數)))
    await interaction.response.send_message(f"🎟️ 折扣碼 {代碼.upper()}：{折扣百分比}% off，可用{可用次數}次。買東西時用 `/折扣購買`。",ephemeral=True)

@經濟_group.command(name="折扣購買",description="用折扣碼買商店商品")
async def discount_buy(interaction:discord.Interaction,商品編號:int,折扣碼:str):
    if not await require_active(interaction): return
    with db() as conn:
        item=conn.execute("SELECT * FROM shop_items WHERE id=? AND guild_id=? AND enabled=1",(商品編號,interaction.guild.id)).fetchone()
        code=conn.execute("SELECT * FROM discount_codes WHERE guild_id=? AND code=? AND uses_left>0",(interaction.guild.id,折扣碼.strip().upper())).fetchone()
    if not item: await interaction.response.send_message("找不到商品，用 `/商店列表` 看編號。",ephemeral=True); return
    if not code: await interaction.response.send_message("折扣碼無效或已用完。",ephemeral=True); return
    price=max(1,round(item["price"]*(100-code["percent"])/100))
    w=wallet_row(interaction.guild.id,interaction.user.id)
    if w["coins"]<price: await interaction.response.send_message(f"火焰幣不足，折扣後需 {price} 幣。",ephemeral=True); return
    with db() as conn:
        conn.execute("UPDATE user_wallets SET coins=coins-? WHERE guild_id=? AND user_id=?",(price,interaction.guild.id,interaction.user.id))
        conn.execute("UPDATE discount_codes SET uses_left=uses_left-1 WHERE guild_id=? AND code=?",(interaction.guild.id,code["code"]))
        conn.execute("INSERT INTO shop_purchases(guild_id,user_id,item_id,price,created_at) VALUES(?,?,?,?,?)",(interaction.guild.id,interaction.user.id,item["id"],price,datetime.now(timezone.utc).isoformat()))
    if item["role_id"]:
        role=interaction.guild.get_role(item["role_id"])
        if role:
            try: await interaction.user.add_roles(role,reason="商店折扣購買")
            except discord.Forbidden: pass
    await interaction.response.send_message(f"🛒 已用折扣碼買「{item['name']}」，原價{item['price']}→{price}幣。",ephemeral=True)

@經濟_group.command(name="點數兌換",description="火焰幣兌換會員點數商品")
@app_commands.choices(項目=[app_commands.Choice(name="100幣換會員徽章紀錄",value="badge"),app_commands.Choice(name="300幣換專屬稱號紀錄",value="title")])
async def points_exchange(interaction:discord.Interaction,項目:app_commands.Choice[str]):
    if not await require_active(interaction): return
    cost=100 if 項目.value=="badge" else 300
    w=wallet_row(interaction.guild.id,interaction.user.id)
    if w["coins"]<cost: await interaction.response.send_message(f"需要{cost}火焰幣，你目前{w['coins']}幣。",ephemeral=True); return
    with db() as conn:
        conn.execute("UPDATE user_wallets SET coins=coins-? WHERE guild_id=? AND user_id=?",(cost,interaction.guild.id,interaction.user.id))
        conn.execute("INSERT INTO point_exchanges(guild_id,user_id,item,cost,created_at) VALUES(?,?,?,?,?)",(interaction.guild.id,interaction.user.id,項目.name,cost,datetime.now(timezone.utc).isoformat()))
    await interaction.response.send_message(f"🎁 已兌換「{項目.name}」，紀錄已保存，管理員可用 `/兌換紀錄` 查看發放。",ephemeral=True)

@經濟_group.command(name="兌換紀錄",description="看點數兌換紀錄（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def exchange_list(interaction:discord.Interaction):
    if not await require_active(interaction): return
    with db() as conn: rows=conn.execute("SELECT * FROM point_exchanges WHERE guild_id=? ORDER BY id DESC LIMIT 15",(interaction.guild.id,)).fetchall()
    text="\n".join(f"{r['created_at'][:10]} <@{r['user_id']}> {r['item']}（{r['cost']}幣）" for r in rows) or "還沒有兌換紀錄。"
    await interaction.response.send_message("🎁 **兌換紀錄**\n"+text,ephemeral=True)

# 語音筆記（文字版）
@生活_group.command(name="語音筆記新增",description="把語音會議重點打字存成筆記")
async def voice_note_add(interaction:discord.Interaction,標題:str,內容:str):
    if not await require_active(interaction): return
    with db() as conn:
        cur=conn.execute("INSERT INTO voice_notes(guild_id,user_id,title,content,created_at) VALUES(?,?,?,?,?)",
            (interaction.guild.id,interaction.user.id,標題[:100],內容[:1500],datetime.now(timezone.utc).isoformat()))
    await interaction.response.send_message(f"📝 筆記 #{cur.lastrowid} 已保存（文字筆記版，真語音轉文字需外部服務金鑰）。",ephemeral=True)

@生活_group.command(name="語音筆記列表",description="看我的語音筆記")
async def voice_note_list(interaction:discord.Interaction):
    if not await require_active(interaction): return
    with db() as conn: rows=conn.execute("SELECT * FROM voice_notes WHERE guild_id=? AND user_id=? ORDER BY id DESC LIMIT 15",(interaction.guild.id,interaction.user.id)).fetchall()
    text="\n".join(f"#{r['id']} {r['created_at'][:10]} {r['title']}：{r['content'][:80]}" for r in rows) or "還沒有筆記。"
    await interaction.response.send_message("📝 **語音筆記**\n"+text[:1900],ephemeral=True)

# 翻譯（對照版）
@生活_group.command(name="翻譯訊息",description="常用中英對照翻譯")
async def translate_cmd(interaction:discord.Interaction,文字:str):
    if not await require_active(interaction): return
    key=文字.strip().lower()
    if key in TRANSLATE_DICT:
        await interaction.response.send_message(f"🌐 {文字} → {TRANSLATE_DICT[key]}",ephemeral=True); return
    hits=[f"{k} → {v}" for k,v in TRANSLATE_DICT.items() if k in key]
    await interaction.response.send_message("🌐 "+"\n".join(hits) if hits else "🌐 常用對照版還翻不了這句（完整翻譯需外部翻譯服務金鑰）。可先用 Google 翻譯：https://translate.google.com",ephemeral=True)

# 天氣（Open-Meteo 免金鑰）
@生活_group.command(name="天氣查詢",description="查詢城市天氣")
async def weather_cmd(interaction:discord.Interaction,城市:str="高雄"):
    if not await require_active(interaction): return
    await interaction.response.defer(ephemeral=True)
    try:
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=8)) as sess:
            async with sess.get("https://geocoding-api.open-meteo.com/v1/search",params={"name":城市,"count":1,"language":"zh"}) as r:
                geo=await r.json()
            if not geo.get("results"): await interaction.followup.send("找不到這個城市，換個寫法試試。",ephemeral=True); return
            place=geo["results"][0]
            async with sess.get("https://api.open-meteo.com/v1/forecast",params={"latitude":place["latitude"],"longitude":place["longitude"],"current":"temperature_2m,relative_humidity_2m,weather_code,wind_speed_10m","daily":"temperature_2m_max,temperature_2m_min,precipitation_probability_max","timezone":"Asia/Taipei","forecast_days":1}) as r:
                data=await r.json()
        cur=data["current"]; daily=data["daily"]
        await interaction.followup.send(f"🌤️ **{place['name']}** 現在 {cur['temperature_2m']}°C，濕度{cur['relative_humidity_2m']}%，風速{cur['wind_speed_10m']}km/h\n今日 {daily['temperature_2m_min'][0]}–{daily['temperature_2m_max'][0]}°C，降雨機率{daily['precipitation_probability_max'][0]}%",ephemeral=True)
    except Exception:
        await interaction.followup.send("天氣查詢失敗，稍後再試。",ephemeral=True)

# 新聞推播設定（RSS 免金鑰，中央社）
@生活_group.command(name="新聞推播設定",description="每天早上8點推播新聞到頻道（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def news_setup(interaction:discord.Interaction,頻道:discord.TextChannel):
    if not await require_active(interaction): return
    update_guild(interaction.guild.id,news_channel_id=頻道.id,news_enabled=1)
    await interaction.response.send_message(f"📰 新聞會每天早上8點推播到 {頻道.mention}（中央社 RSS）。",ephemeral=True)

@生活_group.command(name="新聞立即看",description="立刻看最新新聞標題")
async def news_now(interaction:discord.Interaction):
    if not await require_active(interaction): return
    await interaction.response.defer(ephemeral=True)
    items=await fetch_news()
    await interaction.followup.send("📰 **最新新聞**\n"+("\n".join(items) if items else "目前抓不到新聞，稍後再試。"),ephemeral=True)

async def fetch_news():
    try:
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=8)) as sess:
            async with sess.get("https://feeds.feedburner.com/rsscna/intworld") as r:
                if r.status!=200: return []
                text=await r.text()
        titles=re.findall(r"<item>.*?<title>(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?</title>.*?<link>(.*?)</link>",text,re.S)[:5]
        return [f"・[{t.strip()}]({l.strip()})" for t,l in titles]
    except Exception:
        return []

# 股票（登記/連結版）
@生活_group.command(name="股票登記",description="登記你關注的股票代號")
async def stock_add(interaction:discord.Interaction,代號:str,名稱:str=""):
    if not await require_active(interaction): return
    code=代號.strip().upper()[:10]
    with db() as conn:
        conn.execute("INSERT INTO stock_watch(guild_id,user_id,code,name) VALUES(?,?,?,?) ON CONFLICT(guild_id,user_id,code) DO UPDATE SET name=excluded.name",
            (interaction.guild.id,interaction.user.id,code,名稱[:30]))
    await interaction.response.send_message(f"📈 已登記 {code} {名稱}，用 `/股票查詢` 看連結。",ephemeral=True)

@生活_group.command(name="股票查詢",description="看關注股票與即時行情連結")
async def stock_query(interaction:discord.Interaction,代號:str=""):
    if not await require_active(interaction): return
    if 代號:
        code=代號.strip().upper()
        await interaction.response.send_message(f"📈 {code} 即時行情：https://tw.stock.yahoo.com/quote/{code} （即時報價需證券資料金鑰，這裡給官方查詢連結）",ephemeral=True); return
    with db() as conn: rows=conn.execute("SELECT code,name FROM stock_watch WHERE guild_id=? AND user_id=? ORDER BY code",(interaction.guild.id,interaction.user.id)).fetchall()
    text="\n".join(f"・{r['code']} {r['name']} https://tw.stock.yahoo.com/quote/{r['code']}" for r in rows) or "還沒有登記，用 `/股票登記`。"
    await interaction.response.send_message("📈 **我的關注股票**\n"+text,ephemeral=True)

# YouTube 新片通知（沿用開播通知說明指令）
@設定_group.command(name="新片通知說明",description="YouTube新片/Twitch開播通知設定說明")
async def stream_help(interaction:discord.Interaction):
    await interaction.response.send_message("📺 用 `/開播通知設定` 選 YouTube 填頻道ID（UC開頭）或 Twitch 填帳號，再選通知頻道；機器人每5分鐘檢查，有新片/開播自動通知。`/開播通知列表` 看設定。",ephemeral=True)

# 防洗版 / 白名單 / 圖片審核
@管理_group.command(name="防洗版開關",description="開啟防洗版：連發太快或重複訊息自動刪除（管理員）")
@app_commands.choices(動作=[app_commands.Choice(name="開啟",value=1),app_commands.Choice(name="關閉",value=0)])
@app_commands.checks.has_permissions(administrator=True)
async def antispam_toggle(interaction:discord.Interaction,動作:app_commands.Choice[int]):
    if not await require_active(interaction): return
    update_guild(interaction.guild.id,antispam_enabled=動作.value)
    await interaction.response.send_message("🧹 防洗版已開啟（5秒超過5則或連續重複3次會刪訊息）。" if 動作.value else "防洗版已關閉。",ephemeral=True)

@管理_group.command(name="白名單新增",description="新增連結白名單網域，不會被防詐刪（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def whitelist_add(interaction:discord.Interaction,網域:str):
    if not await require_active(interaction): return
    domain=網域.strip().lower().replace("https://","").replace("http://","").split("/")[0]
    with db() as conn: conn.execute("INSERT OR IGNORE INTO link_whitelist(guild_id,domain) VALUES(?,?)",(interaction.guild.id,domain))
    await interaction.response.send_message(f"✅ 已加入白名單：{domain}",ephemeral=True)

@管理_group.command(name="白名單列表",description="看連結白名單（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def whitelist_list(interaction:discord.Interaction):
    if not await require_active(interaction): return
    domains=sorted(_guild_whitelist(interaction.guild.id))
    await interaction.response.send_message("✅ **本伺服器白名單**\n"+("\n".join(domains) or "（只有內建白名單）"),ephemeral=True)

@管理_group.command(name="白名單刪除",description="移除白名單網域（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def whitelist_del(interaction:discord.Interaction,網域:str):
    if not await require_active(interaction): return
    with db() as conn: cur=conn.execute("DELETE FROM link_whitelist WHERE guild_id=? AND domain=?",(interaction.guild.id,網域.strip().lower()))
    await interaction.response.send_message("已移除。" if cur.rowcount else "找不到這個網域。",ephemeral=True)

@管理_group.command(name="圖片審核開關",description="開啟後圖片先送紀錄頻道審核，通過才發出（管理員）")
@app_commands.choices(動作=[app_commands.Choice(name="開啟",value=1),app_commands.Choice(name="關閉",value=0)])
@app_commands.checks.has_permissions(administrator=True)
async def image_review_toggle(interaction:discord.Interaction,動作:app_commands.Choice[int]):
    if not await require_active(interaction): return
    row=ensure_guild(interaction.guild.id)
    if 動作.value and not row["log_channel_id"]:
        await interaction.response.send_message("先用 `/紀錄頻道設定` 設定審核頻道。",ephemeral=True); return
    update_guild(interaction.guild.id,image_review_enabled=動作.value)
    await interaction.response.send_message("🖼️ 圖片審核已開啟：一般成員圖片會先送審核頻道，管理員按通過才發出。" if 動作.value else "圖片審核已關閉。",ephemeral=True)

# 備份伺服器設定
@設定_group.command(name="備份設定",description="匯出本伺服器機器人設定備份（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def backup_settings(interaction:discord.Interaction):
    if not await require_active(interaction): return
    row=ensure_guild(interaction.guild.id)
    safe={k:row[k] for k in row.keys() if k not in ("trial_start",)}
    import io as _io
    data=json.dumps({"guild_id":interaction.guild.id,"guild_name":interaction.guild.name,"settings":safe,
        "exported_at":datetime.now(TAIPEI).isoformat()},ensure_ascii=False,indent=2).encode("utf-8")
    await interaction.response.send_message("💾 設定備份已匯出，請自己保存（不含任何金鑰）。",
        file=discord.File(_io.BytesIO(data),filename="flame-dc-settings-backup.json"),ephemeral=True)


# ---------------------------------------------------------------- 第三批功能
NL=chr(10)
GACHA=[("普通","火焰小兵",50),("普通","小火苗",50),("稀有","火焰騎士",25),("稀有","熔岩法師",25),("史詩","烈焰龍",12),("傳說","火焰鳳凰",3)]
QUIZ=[("台灣最高的山是？","玉山"),("水的化學式是？","H2O"),("一年有幾個月？","12"),("太陽從哪邊升起？","東邊"),("火焰的英文是？","fire")]

@遊戲_group.command(name="抽卡",description="花50火焰幣抽卡，十連抽保底稀有以上")
@app_commands.choices(次數=[app_commands.Choice(name="單抽50幣",value=1),app_commands.Choice(name="十連抽500幣",value=10)])
async def gacha(interaction:discord.Interaction,次數:app_commands.Choice[int]):
    if not await require_active(interaction): return
    cost=50*次數.value; w=wallet_row(interaction.guild.id,interaction.user.id)
    if w["coins"]<cost: await interaction.response.send_message(f"需要{cost}火焰幣，你目前{w['coins']}幣。",ephemeral=True); return
    results=[]
    with db() as conn:
        conn.execute("UPDATE user_wallets SET coins=coins-? WHERE guild_id=? AND user_id=?",(cost,interaction.guild.id,interaction.user.id))
        for i in range(次數.value):
            pool=GACHA
            if 次數.value==10 and i==9 and all(r[0]=="普通" for r in results): pool=[g for g in GACHA if g[0]!="普通"]
            rarity,name,_=random.choices(pool,weights=[g[2] for g in pool])[0]
            results.append((rarity,name))
            conn.execute("INSERT INTO gacha_cards(guild_id,user_id,rarity,name,created_at) VALUES(?,?,?,?,?)",(interaction.guild.id,interaction.user.id,rarity,name,datetime.now(timezone.utc).isoformat()))
    await interaction.response.send_message("🎴 抽卡結果："+NL+NL.join(f"{r}・{n}" for r,n in results))

@遊戲_group.command(name="卡片收藏",description="看我的抽卡收藏")
async def gacha_collection(interaction:discord.Interaction):
    if not await require_active(interaction): return
    with db() as conn: rows=conn.execute("SELECT rarity,name,COUNT(*) c FROM gacha_cards WHERE guild_id=? AND user_id=? GROUP BY rarity,name ORDER BY c DESC",(interaction.guild.id,interaction.user.id)).fetchall()
    text=NL.join(f"{r['rarity']}・{r['name']} x{r['c']}" for r in rows) or "還沒有卡片，用 `/抽卡`。"
    await interaction.response.send_message("🎴 **卡片收藏**"+NL+text,ephemeral=True)

@遊戲_group.command(name="轉盤",description="轉盤抽獎，選項用｜分隔")
async def wheel(interaction:discord.Interaction,選項:str):
    if not await require_active(interaction): return
    opts=[o.strip() for o in 選項.replace("|","｜").split("｜") if o.strip()][:20]
    if len(opts)<2: await interaction.response.send_message("至少2個選項，用｜分隔。",ephemeral=True); return
    await interaction.response.send_message(f"🎡 轉盤結果：**{random.choice(opts)}**（選項：{'、'.join(opts)}）")

@遊戲_group.command(name="猜拳",description="跟機器人猜拳")
@app_commands.choices(出拳=[app_commands.Choice(name="石頭",value="石頭"),app_commands.Choice(name="剪刀",value="剪刀"),app_commands.Choice(name="布",value="布")])
async def rps(interaction:discord.Interaction,出拳:app_commands.Choice[str]):
    if not await require_active(interaction): return
    bot_choice=random.choice(["石頭","剪刀","布"]); win={"石頭":"剪刀","剪刀":"布","布":"石頭"}
    result="平手！" if 出拳.value==bot_choice else ("你贏了 🎉" if win[出拳.value]==bot_choice else "你輸了 😅")
    await interaction.response.send_message(f"✊ 你出{出拳.value}，機器人出{bot_choice}：{result}")

@遊戲_group.command(name="骰子",description="擲骰子")
async def dice(interaction:discord.Interaction,顆數:int=1,面數:int=6):
    if not await require_active(interaction): return
    n=max(1,min(10,顆數)); sides=max(2,min(100,面數)); rolls=[random.randint(1,sides) for _ in range(n)]
    await interaction.response.send_message(f"🎲 {'、'.join(map(str,rolls))}（合計 {sum(rolls)}）")

@遊戲_group.command(name="硬幣",description="擲硬幣正反面")
async def coin_flip(interaction:discord.Interaction):
    if not await require_active(interaction): return
    await interaction.response.send_message(f"🪙 {random.choice(['正面','反面'])}")

@遊戲_group.command(name="文字接龍開始",description="在目前頻道開始文字接龍")
async def word_chain_start(interaction:discord.Interaction,開頭詞:str):
    if not await require_active(interaction): return
    with db() as conn:
        conn.execute("INSERT INTO word_chain(guild_id,channel_id,last_word,last_user,active) VALUES(?,?,?,?,1) ON CONFLICT(guild_id,channel_id) DO UPDATE SET last_word=excluded.last_word,last_user=excluded.last_user,active=1",
            (interaction.guild.id,interaction.channel.id,開頭詞.strip()[:20],interaction.user.id))
    await interaction.response.send_message(f"🔤 文字接龍開始：**{開頭詞}**，下一個人接「{開頭詞.strip()[-1]}」開頭的詞（直接打字即可，不能連續同一人）。")

@遊戲_group.command(name="文字接龍狀態",description="看目前接龍進度")
async def word_chain_status(interaction:discord.Interaction):
    if not await require_active(interaction): return
    with db() as conn: r=conn.execute("SELECT * FROM word_chain WHERE guild_id=? AND channel_id=? AND active=1",(interaction.guild.id,interaction.channel.id)).fetchone()
    await interaction.response.send_message(f"🔤 目前詞：**{r['last_word']}**，接「{r['last_word'][-1]}」開頭。" if r else "這個頻道還沒開始接龍。",ephemeral=True)

@遊戲_group.command(name="測驗開始",description="開始一題測驗比賽")
async def quiz_start(interaction:discord.Interaction):
    if not await require_active(interaction): return
    q,a=random.choice(QUIZ)
    with db() as conn:
        conn.execute("INSERT INTO quiz_sessions(guild_id,channel_id,question,answer,active,created_at) VALUES(?,?,?,?,1,?) ON CONFLICT(guild_id,channel_id) DO UPDATE SET question=excluded.question,answer=excluded.answer,active=1,created_at=excluded.created_at",
            (interaction.guild.id,interaction.channel.id,q,a,datetime.now(timezone.utc).isoformat()))
    await interaction.response.send_message(f"❓ **測驗**：{q}"+NL+"用 `/測驗答題` 回答，先答對得分。")

@遊戲_group.command(name="測驗答題",description="回答目前測驗")
async def quiz_answer(interaction:discord.Interaction,答案:str):
    if not await require_active(interaction): return
    with db() as conn:
        s=conn.execute("SELECT * FROM quiz_sessions WHERE guild_id=? AND channel_id=? AND active=1",(interaction.guild.id,interaction.channel.id)).fetchone()
        if not s: await interaction.response.send_message("目前沒有進行中的測驗。",ephemeral=True); return
        if 答案.strip().lower()!=s["answer"].lower():
            await interaction.response.send_message("❌ 答錯了，再想想。",ephemeral=True); return
        conn.execute("UPDATE quiz_sessions SET active=0 WHERE guild_id=? AND channel_id=?",(interaction.guild.id,interaction.channel.id))
        conn.execute("INSERT INTO quiz_scores(guild_id,user_id,score) VALUES(?,?,1) ON CONFLICT(guild_id,user_id) DO UPDATE SET score=score+1",(interaction.guild.id,interaction.user.id))
    await interaction.response.send_message(f"🎉 {interaction.user.mention} 答對了！答案是「{s['answer']}」，+1分。")

@遊戲_group.command(name="測驗排行",description="測驗得分排行")
async def quiz_rank(interaction:discord.Interaction):
    if not await require_active(interaction): return
    with db() as conn: rows=conn.execute("SELECT * FROM quiz_scores WHERE guild_id=? ORDER BY score DESC LIMIT 10",(interaction.guild.id,)).fetchall()
    text=NL.join(f"{i+1}. <@{r['user_id']}> {r['score']}分" for i,r in enumerate(rows)) or "還沒有人得分。"
    await interaction.response.send_message("❓ **測驗排行**"+NL+text,ephemeral=True)

@遊戲_group.command(name="排行榜合併",description="等級/火焰幣/邀請/寵物綜合排行")
async def combined_rank(interaction:discord.Interaction):
    if not await require_active(interaction): return
    gid=interaction.guild.id
    with db() as conn:
        lv=conn.execute("SELECT user_id,xp FROM user_levels WHERE guild_id=? ORDER BY xp DESC LIMIT 5",(gid,)).fetchall()
        coins=conn.execute("SELECT user_id,coins FROM user_wallets WHERE guild_id=? ORDER BY coins DESC LIMIT 5",(gid,)).fetchall()
        inv=conn.execute("SELECT inviter_id,COUNT(*) c FROM invite_joins WHERE guild_id=? AND left_at IS NULL GROUP BY inviter_id ORDER BY c DESC LIMIT 5",(gid,)).fetchall()
        pets=conn.execute("SELECT user_id,name,exp FROM pets WHERE guild_id=? ORDER BY exp DESC LIMIT 5",(gid,)).fetchall()
    def fmt(rows,fn): return NL.join(fn(r) for r in rows) or "—"
    await interaction.response.send_message("🏆 **綜合排行榜**"+NL+"**等級**"+NL+fmt(lv,lambda r:f"<@{r['user_id']}> Lv.{level_of(r['xp'])}")+NL+"**火焰幣**"+NL+fmt(coins,lambda r:f"<@{r['user_id']}> {r['coins']}幣")+NL+"**邀請**"+NL+fmt(inv,lambda r:f"<@{r['inviter_id']}> {r['c']}人")+NL+"**寵物**"+NL+fmt(pets,lambda r:f"<@{r['user_id']}> {r['name']} 經驗{r['exp']}"),ephemeral=True)

# 拍賣
@經濟_group.command(name="拍賣上架",description="上架拍賣品")
async def auction_create(interaction:discord.Interaction,物品:str,起標價:int,分鐘:int=60):
    if not await require_active(interaction): return
    ends=datetime.now(timezone.utc)+timedelta(minutes=max(1,min(10080,分鐘)))
    with db() as conn:
        cur=conn.execute("INSERT INTO auctions(guild_id,seller_id,item,start_price,current_price,ends_at) VALUES(?,?,?,?,?,?)",
            (interaction.guild.id,interaction.user.id,物品[:100],max(1,起標價),max(1,起標價),ends.isoformat()))
    await interaction.response.send_message(f"🔨 拍賣 #{cur.lastrowid}「{物品}」起標{起標價}幣，{分鐘}分鐘後結標，用 `/拍賣出價` 競標。")

@經濟_group.command(name="拍賣出價",description="對拍賣品出價")
async def auction_bid(interaction:discord.Interaction,編號:int,出價:int):
    if not await require_active(interaction): return
    with db() as conn:
        a=conn.execute("SELECT * FROM auctions WHERE id=? AND guild_id=? AND done=0",(編號,interaction.guild.id)).fetchone()
        if not a: await interaction.response.send_message("找不到進行中的拍賣。",ephemeral=True); return
        if a["seller_id"]==interaction.user.id: await interaction.response.send_message("不能標自己的物品。",ephemeral=True); return
        if 出價<=a["current_price"]: await interaction.response.send_message(f"出價要高於目前{a['current_price']}幣。",ephemeral=True); return
        w=wallet_row(interaction.guild.id,interaction.user.id)
        if w["coins"]<出價: await interaction.response.send_message("火焰幣不足。",ephemeral=True); return
        conn.execute("UPDATE auctions SET current_price=?,bidder_id=? WHERE id=?",(出價,interaction.user.id,編號))
    await interaction.response.send_message(f"🔨 {interaction.user.mention} 出價{出價}幣，目前最高。")

@經濟_group.command(name="拍賣列表",description="看進行中拍賣")
async def auction_list(interaction:discord.Interaction):
    if not await require_active(interaction): return
    with db() as conn: rows=conn.execute("SELECT * FROM auctions WHERE guild_id=? AND done=0 ORDER BY id DESC LIMIT 15",(interaction.guild.id,)).fetchall()
    text=NL.join(f"#{r['id']} {r['item']}・目前{r['current_price']}幣・賣家<@{r['seller_id']}>" for r in rows) or "目前沒有拍賣。"
    await interaction.response.send_message("🔨 **拍賣列表**"+NL+text,ephemeral=True)

@經濟_group.command(name="拍賣結標",description="賣家或管理員提前結標")
async def auction_close(interaction:discord.Interaction,編號:int):
    if not await require_active(interaction): return
    with db() as conn: a=conn.execute("SELECT * FROM auctions WHERE id=? AND guild_id=? AND done=0",(編號,interaction.guild.id)).fetchone()
    if not a: await interaction.response.send_message("找不到進行中的拍賣。",ephemeral=True); return
    if a["seller_id"]!=interaction.user.id and not interaction.user.guild_permissions.administrator:
        await interaction.response.send_message("只有賣家或管理員能結標。",ephemeral=True); return
    msg=await settle_auction(a)
    await interaction.response.send_message(msg)

async def settle_auction(a):
    with db() as conn:
        cur=conn.execute("UPDATE auctions SET done=1 WHERE id=? AND done=0",(a["id"],))
        if not cur.rowcount: return "已結標。"
        if not a["bidder_id"]: return f"🔨 拍賣 #{a['id']}「{a['item']}」無人出價，流標。"
        w=conn.execute("SELECT coins FROM user_wallets WHERE guild_id=? AND user_id=?",(a["guild_id"],a["bidder_id"])).fetchone()
        if not w or w["coins"]<a["current_price"]: return f"🔨 拍賣 #{a['id']} 得標者火焰幣不足，交易取消。"
        conn.execute("UPDATE user_wallets SET coins=coins-? WHERE guild_id=? AND user_id=?",(a["current_price"],a["guild_id"],a["bidder_id"]))
        conn.execute("INSERT INTO user_wallets(guild_id,user_id,coins) VALUES(?,?,?) ON CONFLICT(guild_id,user_id) DO UPDATE SET coins=coins+excluded.coins",(a["guild_id"],a["seller_id"],a["current_price"]))
    return f"🎉 拍賣 #{a['id']}「{a['item']}」由 <@{a['bidder_id']}> 以{a['current_price']}幣得標，幣已轉給賣家。"

# 玩家交易
@經濟_group.command(name="交易發起",description="向成員發起火焰幣交易")
async def trade_create(interaction:discord.Interaction,對方:discord.Member,給出幣:int,換取說明:str):
    if not await require_active(interaction): return
    if 給出幣<1: await interaction.response.send_message("幣數至少1。",ephemeral=True); return
    w=wallet_row(interaction.guild.id,interaction.user.id)
    if w["coins"]<給出幣: await interaction.response.send_message("火焰幣不足。",ephemeral=True); return
    with db() as conn:
        cur=conn.execute("INSERT INTO trades(guild_id,from_id,to_id,coins,note,created_at) VALUES(?,?,?,?,?,?)",
            (interaction.guild.id,interaction.user.id,對方.id,給出幣,換取說明[:200],datetime.now(timezone.utc).isoformat()))
        tid=cur.lastrowid
    view=discord.ui.View(timeout=None)
    view.add_item(discord.ui.Button(label="✅ 接受交易",style=discord.ButtonStyle.success,custom_id=f"flame_trade:{tid}:ok"))
    view.add_item(discord.ui.Button(label="🚫 拒絕",style=discord.ButtonStyle.danger,custom_id=f"flame_trade:{tid}:no"))
    await interaction.response.send_message(f"🤝 {對方.mention} {interaction.user.mention} 想用{給出幣}火焰幣換「{換取說明}」，請按按鈕決定（交易#{tid}）。",view=view)

# 紅包
@經濟_group.command(name="紅包發放",description="發紅包雨，大家搶")
async def red_packet_create(interaction:discord.Interaction,總幣:int,份數:int):
    if not await require_active(interaction): return
    if 總幣<份數 or 份數<1 or 份數>100: await interaction.response.send_message("總幣要大於等於份數，份數1到100。",ephemeral=True); return
    w=wallet_row(interaction.guild.id,interaction.user.id)
    if w["coins"]<總幣: await interaction.response.send_message("火焰幣不足。",ephemeral=True); return
    with db() as conn:
        conn.execute("UPDATE user_wallets SET coins=coins-? WHERE guild_id=? AND user_id=?",(總幣,interaction.guild.id,interaction.user.id))
        cur=conn.execute("INSERT INTO red_packets(guild_id,sender_id,total,parts,remaining_coins,remaining_parts,created_at) VALUES(?,?,?,?,?,?,?)",
            (interaction.guild.id,interaction.user.id,總幣,份數,總幣,份數,datetime.now(timezone.utc).isoformat()))
        rid=cur.lastrowid
    view=discord.ui.View(timeout=None)
    view.add_item(discord.ui.Button(label="🧧 搶紅包",style=discord.ButtonStyle.danger,custom_id=f"flame_red:{rid}"))
    await interaction.response.send_message(f"🧧 {interaction.user.mention} 發紅包雨！共{總幣}幣、{份數}份，快搶！",view=view)

# 許願池 / 漂流瓶 / 告白牆
@社群_group.command(name="許願",description="把願望丟進許願池")
async def wish_make(interaction:discord.Interaction,願望:str):
    if not await require_active(interaction): return
    with db() as conn: conn.execute("INSERT INTO wishes(guild_id,user_id,wish,created_at) VALUES(?,?,?,?)",(interaction.guild.id,interaction.user.id,願望[:300],datetime.now(timezone.utc).isoformat()))
    await interaction.response.send_message("🌠 願望已丟進許願池，祝你實現！",ephemeral=True)

@社群_group.command(name="許願池",description="看大家的願望")
async def wish_pool(interaction:discord.Interaction):
    if not await require_active(interaction): return
    with db() as conn: rows=conn.execute("SELECT * FROM wishes WHERE guild_id=? ORDER BY id DESC LIMIT 15",(interaction.guild.id,)).fetchall()
    text=NL.join(f"🌠 <@{r['user_id']}>：{r['wish']}" for r in rows) or "許願池還空著。"
    await interaction.response.send_message("🌠 **許願池**"+NL+text,ephemeral=True)

@社群_group.command(name="漂流瓶丟",description="丟一個漂流瓶")
async def bottle_throw(interaction:discord.Interaction,內容:str):
    if not await require_active(interaction): return
    with db() as conn: conn.execute("INSERT INTO bottles(guild_id,user_id,content,created_at) VALUES(?,?,?,?)",(interaction.guild.id,interaction.user.id,內容[:500],datetime.now(timezone.utc).isoformat()))
    await interaction.response.send_message("🍾 漂流瓶已丟出海。",ephemeral=True)

@社群_group.command(name="漂流瓶撿",description="隨機撿一個漂流瓶")
async def bottle_pick(interaction:discord.Interaction):
    if not await require_active(interaction): return
    with db() as conn:
        rows=conn.execute("SELECT * FROM bottles WHERE guild_id=? AND user_id!=? ORDER BY RANDOM() LIMIT 1",(interaction.guild.id,interaction.user.id)).fetchall()
    await interaction.response.send_message(f"🍾 你撿到漂流瓶：{rows[0]['content']}" if rows else "海邊還沒有漂流瓶。",ephemeral=True)

@社群_group.command(name="告白牆設定",description="告白要發到哪個頻道（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def confession_setup(interaction:discord.Interaction,頻道:discord.TextChannel):
    if not await require_active(interaction): return
    update_guild(interaction.guild.id,confession_channel_id=頻道.id)
    await interaction.response.send_message(f"💌 告白會匿名發到 {頻道.mention}。",ephemeral=True)

@社群_group.command(name="告白",description="匿名告白到告白牆")
async def confession_send(interaction:discord.Interaction,內容:str):
    if not await require_active(interaction): return
    row=ensure_guild(interaction.guild.id)
    ch=interaction.guild.get_channel(row["confession_channel_id"]) if row["confession_channel_id"] else None
    if not isinstance(ch,discord.TextChannel): await interaction.response.send_message("管理員還沒設定告白牆頻道。",ephemeral=True); return
    e=discord.Embed(title="💌 匿名告白",description=內容[:1000],color=discord.Color.pink()); e.set_footer(text=BRAND)
    await ch.send(embed=e)
    await interaction.response.send_message("💌 已匿名發到告白牆。",ephemeral=True)

# 匿名聊天
@社群_group.command(name="匿名聊天設定",description="設定匿名聊天頻道（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def anon_chat_setup(interaction:discord.Interaction,頻道:discord.TextChannel):
    if not await require_active(interaction): return
    update_guild(interaction.guild.id,anon_channel_id=頻道.id)
    await interaction.response.send_message(f"🎭 匿名訊息會發到 {頻道.mention}，用 `/匿名發言`。",ephemeral=True)

@社群_group.command(name="匿名發言",description="匿名發一則訊息")
async def anon_say(interaction:discord.Interaction,內容:str):
    if not await require_active(interaction): return
    row=ensure_guild(interaction.guild.id)
    ch=interaction.guild.get_channel(row["anon_channel_id"]) if row["anon_channel_id"] else None
    if not isinstance(ch,discord.TextChannel): await interaction.response.send_message("管理員還沒設定匿名聊天頻道。",ephemeral=True); return
    await ch.send(f"🎭 匿名：{內容[:1000]}")
    await interaction.response.send_message("已匿名發出。",ephemeral=True)

# 點歌 / 音樂佇列（連結版）
@休閒_group.command(name="點歌",description="點歌加入佇列（連結版）")
async def song_request(interaction:discord.Interaction,歌名或連結:str):
    if not await require_active(interaction): return
    with db() as conn:
        cur=conn.execute("INSERT INTO song_queue(guild_id,user_id,song,created_at) VALUES(?,?,?,?)",(interaction.guild.id,interaction.user.id,歌名或連結[:300],datetime.now(timezone.utc).isoformat()))
    await interaction.response.send_message(f"🎵 已加入佇列 #{cur.lastrowid}：{歌名或連結}（佇列/連結版，真語音播放需音樂串流服務）")

@休閒_group.command(name="音樂佇列",description="看點歌佇列")
async def song_queue_list(interaction:discord.Interaction):
    if not await require_active(interaction): return
    with db() as conn: rows=conn.execute("SELECT * FROM song_queue WHERE guild_id=? AND done=0 ORDER BY id LIMIT 15",(interaction.guild.id,)).fetchall()
    text=NL.join(f"#{r['id']} {r['song']}（<@{r['user_id']}>）" for r in rows) or "佇列是空的。"
    await interaction.response.send_message("🎵 **音樂佇列**"+NL+text,ephemeral=True)

@休閒_group.command(name="音樂跳歌",description="跳過佇列第一首")
async def song_skip(interaction:discord.Interaction):
    if not await require_active(interaction): return
    with db() as conn:
        r=conn.execute("SELECT * FROM song_queue WHERE guild_id=? AND done=0 ORDER BY id LIMIT 1",(interaction.guild.id,)).fetchone()
        if r: conn.execute("UPDATE song_queue SET done=1 WHERE id=?",(r["id"],))
    await interaction.response.send_message(f"⏭️ 已跳過：{r['song']}" if r else "佇列是空的。",ephemeral=True)

@休閒_group.command(name="變聲設定",description="設定你的語音變聲偏好")
@app_commands.choices(效果=[app_commands.Choice(name="原聲",value="原聲"),app_commands.Choice(name="低沉",value="低沉"),app_commands.Choice(name="高音",value="高音"),app_commands.Choice(name="機器人",value="機器人"),app_commands.Choice(name="回音",value="回音")])
async def voice_effect(interaction:discord.Interaction,效果:app_commands.Choice[str]):
    if not await require_active(interaction): return
    with db() as conn:
        conn.execute("INSERT INTO voice_effects(guild_id,user_id,effect) VALUES(?,?,?) ON CONFLICT(guild_id,user_id) DO UPDATE SET effect=excluded.effect",(interaction.guild.id,interaction.user.id,效果.value))
    await interaction.response.send_message(f"🎙️ 變聲偏好已設為「{效果.value}」（設定版，真變聲需語音處理服務）。",ephemeral=True)

# 會議紀錄
@休閒_group.command(name="會議紀錄新增",description="新增會議紀錄")
async def meeting_add(interaction:discord.Interaction,標題:str,內容:str):
    if not await require_active(interaction): return
    with db() as conn:
        cur=conn.execute("INSERT INTO meeting_notes(guild_id,user_id,title,content,created_at) VALUES(?,?,?,?,?)",(interaction.guild.id,interaction.user.id,標題[:100],內容[:1500],datetime.now(timezone.utc).isoformat()))
    await interaction.response.send_message(f"🗒️ 會議紀錄 #{cur.lastrowid} 已保存。",ephemeral=True)

@休閒_group.command(name="會議紀錄列表",description="看會議紀錄")
async def meeting_list(interaction:discord.Interaction):
    if not await require_active(interaction): return
    with db() as conn: rows=conn.execute("SELECT * FROM meeting_notes WHERE guild_id=? ORDER BY id DESC LIMIT 15",(interaction.guild.id,)).fetchall()
    text=NL.join(f"#{r['id']} {r['created_at'][:10]} {r['title']}：{r['content'][:80]}" for r in rows) or "還沒有會議紀錄。"
    await interaction.response.send_message("🗒️ **會議紀錄**"+NL+text[:1900],ephemeral=True)

# 匿名投票
@社群_group.command(name="匿名投票",description="匿名投票，不顯示誰投哪個")
@app_commands.describe(選項="用｜分隔，最多5個")
async def anon_poll(interaction:discord.Interaction,問題:str,選項:str):
    if not await require_active(interaction): return
    opts=[o.strip() for o in 選項.replace("|","｜").split("｜") if o.strip()][:5]
    if len(opts)<2: await interaction.response.send_message("至少2個選項。",ephemeral=True); return
    with db() as conn:
        cur=conn.execute("INSERT INTO anon_polls(guild_id,channel_id,question,options,creator_id) VALUES(?,?,?,?,?)",(interaction.guild.id,interaction.channel.id,問題,json.dumps(opts,ensure_ascii=False),interaction.user.id))
        pid=cur.lastrowid
    view=discord.ui.View(timeout=None)
    for i,o in enumerate(opts): view.add_item(discord.ui.Button(label=o[:80],style=discord.ButtonStyle.primary,custom_id=f"flame_anonpoll:{pid}:{i}"))
    view.add_item(discord.ui.Button(label="看結果",style=discord.ButtonStyle.secondary,custom_id=f"flame_anonpoll:{pid}:result"))
    await interaction.response.send_message(f"🎭 **匿名投票**：{問題}"+NL+"投票不公開身分。",view=view)

# 分組 / 分隊
@活動_group.command(name="抽籤分組",description="把名單隨機分組，名單用空白或逗號分隔")
async def group_draw(interaction:discord.Interaction,名單:str,組數:int):
    if not await require_active(interaction): return
    names=[n.strip() for n in re.split(r"[\s,，、]+",名單) if n.strip()]
    if len(names)<2 or 組數<1: await interaction.response.send_message("名單至少2人，組數至少1。",ephemeral=True); return
    random.shuffle(names); groups=[[] for _ in range(min(組數,len(names)))]
    for i,n in enumerate(names): groups[i%len(groups)].append(n)
    await interaction.response.send_message("🎲 **抽籤分組**"+NL+NL.join(f"第{i+1}組：{'、'.join(g)}" for i,g in enumerate(groups)))

@活動_group.command(name="隨機分隊",description="把名單隨機分成兩隊")
async def team_draw(interaction:discord.Interaction,名單:str):
    if not await require_active(interaction): return
    names=[n.strip() for n in re.split(r"[\s,，、]+",名單) if n.strip()]
    if len(names)<2: await interaction.response.send_message("名單至少2人。",ephemeral=True); return
    random.shuffle(names); half=(len(names)+1)//2
    await interaction.response.send_message(f"⚔️ 紅隊：{'、'.join(names[:half])}"+NL+f"🔵 藍隊：{'、'.join(names[half:])}")

# 賽程
@活動_group.command(name="賽程建立",description="建立比賽賽程（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def match_create(interaction:discord.Interaction,隊伍一:str,隊伍二:str,時間:str):
    if not await require_active(interaction): return
    with db() as conn:
        cur=conn.execute("INSERT INTO matches(guild_id,team1,team2,match_time) VALUES(?,?,?,?)",(interaction.guild.id,隊伍一[:50],隊伍二[:50],時間[:50]))
    await interaction.response.send_message(f"🏟️ 賽程 #{cur.lastrowid}：{隊伍一} vs {隊伍二}，{時間}")

@活動_group.command(name="賽程列表",description="看比賽賽程與比分")
async def match_list(interaction:discord.Interaction):
    if not await require_active(interaction): return
    with db() as conn: rows=conn.execute("SELECT * FROM matches WHERE guild_id=? ORDER BY id DESC LIMIT 15",(interaction.guild.id,)).fetchall()
    text=NL.join(f"#{r['id']} {r['team1']} {r['score1']}:{r['score2']} {r['team2']}・{r['match_time']}" for r in rows) or "還沒有賽程。"
    await interaction.response.send_message("🏟️ **賽程**"+NL+text,ephemeral=True)

@活動_group.command(name="賽程比分",description="登記比賽比分（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def match_score(interaction:discord.Interaction,編號:int,隊伍一分:int,隊伍二分:int):
    if not await require_active(interaction): return
    with db() as conn: cur=conn.execute("UPDATE matches SET score1=?,score2=? WHERE id=? AND guild_id=?",(隊伍一分,隊伍二分,編號,interaction.guild.id))
    await interaction.response.send_message("比分已登記。" if cur.rowcount else "找不到賽程。",ephemeral=True)

# 候補 / 請假 / 值班
@活動_group.command(name="候補加入",description="活動額滿時加入候補")
async def waitlist_join(interaction:discord.Interaction,活動編號:int):
    if not await require_active(interaction): return
    with db() as conn:
        ev=conn.execute("SELECT * FROM events WHERE id=? AND guild_id=? AND cancelled=0",(活動編號,interaction.guild.id)).fetchone()
        if not ev: await interaction.response.send_message("找不到活動。",ephemeral=True); return
        conn.execute("INSERT OR IGNORE INTO waitlist(event_id,guild_id,user_id,created_at) VALUES(?,?,?,?)",(活動編號,interaction.guild.id,interaction.user.id,datetime.now(timezone.utc).isoformat()))
        pos=conn.execute("SELECT COUNT(*) c FROM waitlist WHERE event_id=?",(活動編號,)).fetchone()["c"]
    await interaction.response.send_message(f"📋 已加入「{ev['title']}」候補，目前候補{pos}人。",ephemeral=True)

@活動_group.command(name="候補名單",description="看活動候補名單")
async def waitlist_list(interaction:discord.Interaction,活動編號:int):
    if not await require_active(interaction): return
    with db() as conn: rows=conn.execute("SELECT user_id FROM waitlist WHERE event_id=? AND guild_id=? ORDER BY created_at",(活動編號,interaction.guild.id)).fetchall()
    await interaction.response.send_message("📋 候補："+("、".join(f"<@{r['user_id']}>" for r in rows) or "沒有人候補"),ephemeral=True)

@生活_group.command(name="請假申請",description="申請請假")
async def leave_request(interaction:discord.Interaction,日期:str,原因:str):
    if not await require_active(interaction): return
    with db() as conn:
        cur=conn.execute("INSERT INTO leave_requests(guild_id,user_id,leave_date,reason,created_at) VALUES(?,?,?,?,?)",(interaction.guild.id,interaction.user.id,日期[:30],原因[:300],datetime.now(timezone.utc).isoformat()))
    await interaction.response.send_message(f"🏖️ 請假申請 #{cur.lastrowid} 已送出（{日期}：{原因}），等管理員核准。",ephemeral=True)

@生活_group.command(name="請假列表",description="看請假申請（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def leave_list(interaction:discord.Interaction):
    if not await require_active(interaction): return
    with db() as conn: rows=conn.execute("SELECT * FROM leave_requests WHERE guild_id=? ORDER BY id DESC LIMIT 15",(interaction.guild.id,)).fetchall()
    text=NL.join(f"#{r['id']} <@{r['user_id']}> {r['leave_date']} {r['reason']}（{r['status']}）" for r in rows) or "沒有請假申請。"
    await interaction.response.send_message("🏖️ **請假申請**"+NL+text,ephemeral=True)

@生活_group.command(name="請假核准",description="核准或駁回請假（管理員）")
@app_commands.choices(決定=[app_commands.Choice(name="核准",value="已核准"),app_commands.Choice(name="駁回",value="已駁回")])
@app_commands.checks.has_permissions(administrator=True)
async def leave_approve(interaction:discord.Interaction,編號:int,決定:app_commands.Choice[str]):
    if not await require_active(interaction): return
    with db() as conn: cur=conn.execute("UPDATE leave_requests SET status=? WHERE id=? AND guild_id=?",(決定.value,編號,interaction.guild.id))
    await interaction.response.send_message(f"請假 #{編號} {決定.value}。" if cur.rowcount else "找不到申請。",ephemeral=True)

@生活_group.command(name="值班表設定",description="設定值班人員（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def duty_set(interaction:discord.Interaction,星期:str,成員:discord.Member):
    if not await require_active(interaction): return
    with db() as conn:
        conn.execute("INSERT INTO duty_roster(guild_id,weekday,user_id) VALUES(?,?,?) ON CONFLICT(guild_id,weekday) DO UPDATE SET user_id=excluded.user_id",(interaction.guild.id,星期[:10],成員.id))
    await interaction.response.send_message(f"🗓️ {星期} 值班：{成員.mention}",ephemeral=True)

@生活_group.command(name="值班表查看",description="看值班表")
async def duty_list(interaction:discord.Interaction):
    if not await require_active(interaction): return
    with db() as conn: rows=conn.execute("SELECT * FROM duty_roster WHERE guild_id=? ORDER BY weekday",(interaction.guild.id,)).fetchall()
    text=NL.join(f"{r['weekday']}：<@{r['user_id']}>" for r in rows) or "還沒設定值班表。"
    await interaction.response.send_message("🗓️ **值班表**"+NL+text,ephemeral=True)

# 公告多頻道 / 跨伺服器
@管理_group.command(name="公告多頻道",description="同時公告到多個頻道（管理員）")
@app_commands.describe(頻道們="頻道ID用逗號分隔，或留空發到所有文字頻道")
@app_commands.checks.has_permissions(administrator=True)
async def announce_multi(interaction:discord.Interaction,內容:str,頻道們:str=""):
    if not await require_active(interaction): return
    if 頻道們.strip():
        targets=[]
        for part in re.split(r"[\s,，]+",頻道們):
            if part.isdigit():
                ch=interaction.guild.get_channel(int(part))
                if isinstance(ch,discord.TextChannel): targets.append(ch)
    else:
        targets=[c for c in interaction.guild.text_channels if c.permissions_for(interaction.guild.me).send_messages][:20]
    sent=0
    for ch in targets:
        try: await ch.send(f"📢 **公告**{NL}{內容[:1800]}"); sent+=1
        except discord.Forbidden: pass
    await interaction.response.send_message(f"📢 已公告到 {sent} 個頻道。",ephemeral=True)

@社群_group.command(name="跨伺服器聊天設定",description="設定跨伺服器聊天頻道（管理員，兩邊都要設定）")
@app_commands.checks.has_permissions(administrator=True)
async def cross_chat_setup(interaction:discord.Interaction,頻道:discord.TextChannel):
    if not await require_active(interaction): return
    update_guild(interaction.guild.id,cross_channel_id=頻道.id,cross_enabled=1)
    await interaction.response.send_message(f"🌐 跨伺服器聊天已開啟：{頻道.mention} 的訊息會同步到其他有開啟的伺服器。",ephemeral=True)

@社群_group.command(name="跨伺服器聊天關閉",description="關閉跨伺服器聊天（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def cross_chat_off(interaction:discord.Interaction):
    if not await require_active(interaction): return
    update_guild(interaction.guild.id,cross_enabled=0)
    await interaction.response.send_message("🌐 跨伺服器聊天已關閉。",ephemeral=True)

# 生日卡 / 節日 / 限時任務
@生活_group.command(name="生日卡",description="產生生日卡圖片給成員")
async def birthday_card(interaction:discord.Interaction,成員:discord.Member):
    if not await require_active(interaction): return
    await interaction.response.defer()
    f=await make_welcome_card(成員)
    if f: await interaction.followup.send(f"🎂 {成員.mention} 生日快樂！",file=f)
    else: await interaction.followup.send(f"🎂 {成員.mention} 生日快樂！")

@活動_group.command(name="節日活動建立",description="建立節日活動（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def festival_create(interaction:discord.Interaction,節日:str,日期:str,活動內容:str):
    if not await require_active(interaction): return
    with db() as conn:
        cur=conn.execute("INSERT INTO festival_events(guild_id,festival,event_date,content) VALUES(?,?,?,?)",(interaction.guild.id,節日[:50],日期[:30],活動內容[:500]))
    await interaction.response.send_message(f"🎉 節日活動 #{cur.lastrowid}：{節日}（{日期}）{活動內容}")

@活動_group.command(name="節日活動列表",description="看節日活動")
async def festival_list(interaction:discord.Interaction):
    if not await require_active(interaction): return
    with db() as conn: rows=conn.execute("SELECT * FROM festival_events WHERE guild_id=? ORDER BY id DESC LIMIT 15",(interaction.guild.id,)).fetchall()
    text=NL.join(f"🎉 {r['festival']}（{r['event_date']}）：{r['content']}" for r in rows) or "還沒有節日活動。"
    await interaction.response.send_message(text,ephemeral=True)

@活動_group.command(name="限時任務建立",description="建立限時任務（管理員）")
@app_commands.checks.has_permissions(administrator=True)
async def limited_task_create(interaction:discord.Interaction,任務:str,獎勵幣:int,小時:int=24):
    if not await require_active(interaction): return
    ends=datetime.now(timezone.utc)+timedelta(hours=max(1,min(720,小時)))
    with db() as conn:
        cur=conn.execute("INSERT INTO limited_tasks(guild_id,title,reward,ends_at) VALUES(?,?,?,?)",(interaction.guild.id,任務[:200],max(1,獎勵幣),ends.isoformat()))
    await interaction.response.send_message(f"⏳ 限時任務 #{cur.lastrowid}：{任務}，獎勵{獎勵幣}幣，{小時}小時內用 `/限時任務完成` 領取。")

@活動_group.command(name="限時任務完成",description="完成限時任務領獎")
async def limited_task_done(interaction:discord.Interaction,編號:int):
    if not await require_active(interaction): return
    with db() as conn:
        t=conn.execute("SELECT * FROM limited_tasks WHERE id=? AND guild_id=?",(編號,interaction.guild.id)).fetchone()
        if not t: await interaction.response.send_message("找不到任務。",ephemeral=True); return
        if datetime.fromisoformat(t["ends_at"])<=datetime.now(timezone.utc):
            await interaction.response.send_message("任務已過期。",ephemeral=True); return
        cur=conn.execute("INSERT OR IGNORE INTO limited_task_done(task_id,user_id) VALUES(?,?)",(編號,interaction.user.id))
        if not cur.rowcount: await interaction.response.send_message("你已領過這個任務。",ephemeral=True); return
        conn.execute("INSERT INTO user_wallets(guild_id,user_id,coins) VALUES(?,?,?) ON CONFLICT(guild_id,user_id) DO UPDATE SET coins=coins+excluded.coins",(interaction.guild.id,interaction.user.id,t["reward"]))
    await interaction.response.send_message(f"🎁 限時任務完成，領到{t['reward']}火焰幣！",ephemeral=True)

# 寶箱/打怪/釣魚/農場
def _rpg_cooldown(guild_id,user_id,key,seconds):
    now=datetime.now(timezone.utc)
    with db() as conn:
        r=conn.execute("SELECT last_at FROM rpg_cooldowns WHERE guild_id=? AND user_id=? AND action=?",(guild_id,user_id,key)).fetchone()
        if r:
            left=seconds-(now-datetime.fromisoformat(r["last_at"])).total_seconds()
            if left>0: return int(left)
        conn.execute("INSERT INTO rpg_cooldowns(guild_id,user_id,action,last_at) VALUES(?,?,?,?) ON CONFLICT(guild_id,user_id,action) DO UPDATE SET last_at=excluded.last_at",(guild_id,user_id,key,now.isoformat()))
    return 0

def _add_coins(guild_id,user_id,amount):
    with db() as conn:
        conn.execute("INSERT INTO user_wallets(guild_id,user_id,coins) VALUES(?,?,?) ON CONFLICT(guild_id,user_id) DO UPDATE SET coins=coins+excluded.coins",(guild_id,user_id,amount))

@休閒_group.command(name="寶箱開啟",description="開啟寶箱拿火焰幣（每小時一次）")
async def chest_open(interaction:discord.Interaction):
    if not await require_active(interaction): return
    left=_rpg_cooldown(interaction.guild.id,interaction.user.id,"chest",3600)
    if left: await interaction.response.send_message(f"寶箱冷卻中，還剩{left//60}分鐘。",ephemeral=True); return
    coins=random.choice([10,20,30,50,80,150]); _add_coins(interaction.guild.id,interaction.user.id,coins)
    await interaction.response.send_message(f"🎁 開寶箱得到{coins}火焰幣！")

@休閒_group.command(name="打怪",description="打怪賺火焰幣與經驗（每5分鐘一次）")
async def hunt(interaction:discord.Interaction):
    if not await require_active(interaction): return
    left=_rpg_cooldown(interaction.guild.id,interaction.user.id,"hunt",300)
    if left: await interaction.response.send_message(f"休息中，還剩{left}秒。",ephemeral=True); return
    monster=random.choice(["史萊姆","哥布林","火焰狼","熔岩巨人","暗影刺客"])
    if random.random()<0.75:
        coins=random.randint(5,40); _add_coins(interaction.guild.id,interaction.user.id,coins)
        await interaction.response.send_message(f"⚔️ 打敗{monster}！得到{coins}火焰幣。")
    else:
        await interaction.response.send_message(f"💨 {monster}太強了，你先撤退，沒拿到獎勵。")

@休閒_group.command(name="釣魚",description="釣魚賺火焰幣（每5分鐘一次）")
async def fishing(interaction:discord.Interaction):
    if not await require_active(interaction): return
    left=_rpg_cooldown(interaction.guild.id,interaction.user.id,"fish",300)
    if left: await interaction.response.send_message(f"魚還沒上鉤，還剩{left}秒。",ephemeral=True); return
    fish,coins=random.choice([("小魚",5),("鯉魚",15),("金魚",40),("傳說火焰魚",120),("空罐子",0)])
    if coins: _add_coins(interaction.guild.id,interaction.user.id,coins)
    await interaction.response.send_message(f"🎣 釣到{fish}！{'賣了'+str(coins)+'火焰幣。' if coins else '沒價值。'}")

@休閒_group.command(name="農場狀態",description="看我的農場")
async def farm_status(interaction:discord.Interaction):
    if not await require_active(interaction): return
    with db() as conn: r=conn.execute("SELECT * FROM farm_plots WHERE guild_id=? AND user_id=?",(interaction.guild.id,interaction.user.id)).fetchone()
    if not r: await interaction.response.send_message("🌾 農場是空的，用 `/農場種植` 種作物。",ephemeral=True); return
    ready=datetime.fromisoformat(r["ready_at"])<=datetime.now(timezone.utc)
    await interaction.response.send_message(f"🌾 {r['crop']}：{'可以收成了！用 `/農場收成`' if ready else '成長中，'+datetime.fromisoformat(r['ready_at']).astimezone(TAIPEI).strftime('%H:%M')+' 可收成'}",ephemeral=True)

@休閒_group.command(name="農場種植",description="種植作物，1小時後收成")
@app_commands.choices(作物=[app_commands.Choice(name="小麥（成本10，賣25）",value="小麥"),app_commands.Choice(name="番茄（成本30，賣70）",value="番茄"),app_commands.Choice(name="火焰椒（成本80，賣200）",value="火焰椒")])
async def farm_plant(interaction:discord.Interaction,作物:app_commands.Choice[str]):
    if not await require_active(interaction): return
    cost={"小麥":10,"番茄":30,"火焰椒":80}[作物.value]
    w=wallet_row(interaction.guild.id,interaction.user.id)
    if w["coins"]<cost: await interaction.response.send_message(f"需要{cost}火焰幣。",ephemeral=True); return
    with db() as conn:
        old=conn.execute("SELECT * FROM farm_plots WHERE guild_id=? AND user_id=?",(interaction.guild.id,interaction.user.id)).fetchone()
        if old: await interaction.response.send_message("農場已有作物，先收成。",ephemeral=True); return
        conn.execute("UPDATE user_wallets SET coins=coins-? WHERE guild_id=? AND user_id=?",(cost,interaction.guild.id,interaction.user.id))
        conn.execute("INSERT INTO farm_plots(guild_id,user_id,crop,ready_at) VALUES(?,?,?,?)",(interaction.guild.id,interaction.user.id,作物.value,(datetime.now(timezone.utc)+timedelta(hours=1)).isoformat()))
    await interaction.response.send_message(f"🌱 已種下{作物.value}，1小時後收成。",ephemeral=True)

@休閒_group.command(name="農場收成",description="收成作物賣錢")
async def farm_harvest(interaction:discord.Interaction):
    if not await require_active(interaction): return
    with db() as conn:
        r=conn.execute("SELECT * FROM farm_plots WHERE guild_id=? AND user_id=?",(interaction.guild.id,interaction.user.id)).fetchone()
        if not r: await interaction.response.send_message("農場是空的。",ephemeral=True); return
        if datetime.fromisoformat(r["ready_at"])>datetime.now(timezone.utc):
            await interaction.response.send_message("還沒成熟，再等等。",ephemeral=True); return
        conn.execute("DELETE FROM farm_plots WHERE guild_id=? AND user_id=?",(interaction.guild.id,interaction.user.id))
    sell={"小麥":25,"番茄":70,"火焰椒":200}[r["crop"]]; _add_coins(interaction.guild.id,interaction.user.id,sell)
    await interaction.response.send_message(f"🌾 收成{r['crop']}，賣了{sell}火焰幣！")

# 婚姻 / 師徒 / 好友 / 黑名單
@關係_group.command(name="求婚",description="向成員求婚")
async def propose(interaction:discord.Interaction,對方:discord.Member):
    if not await require_active(interaction): return
    if 對方.id==interaction.user.id or 對方.bot: await interaction.response.send_message("不能跟自己或機器人結婚。",ephemeral=True); return
    with db() as conn:
        married=conn.execute("SELECT * FROM marriages WHERE guild_id=? AND (user1=? OR user2=?)",(interaction.guild.id,interaction.user.id,interaction.user.id)).fetchone()
        if married: await interaction.response.send_message("你已經結婚了，先 `/離婚`。",ephemeral=True); return
        conn.execute("INSERT INTO marriage_proposals(guild_id,from_id,to_id,created_at) VALUES(?,?,?,?) ON CONFLICT(guild_id,from_id,to_id) DO UPDATE SET created_at=excluded.created_at",(interaction.guild.id,interaction.user.id,對方.id,datetime.now(timezone.utc).isoformat()))
    view=discord.ui.View(timeout=None)
    view.add_item(discord.ui.Button(label="💍 我願意",style=discord.ButtonStyle.success,custom_id=f"flame_marry:{interaction.user.id}:{對方.id}"))
    await interaction.response.send_message(f"💍 {對方.mention} {interaction.user.mention} 向你求婚！",view=view)

@關係_group.command(name="婚姻狀態",description="看我的婚姻狀態")
async def marriage_status(interaction:discord.Interaction):
    if not await require_active(interaction): return
    with db() as conn: r=conn.execute("SELECT * FROM marriages WHERE guild_id=? AND (user1=? OR user2=?)",(interaction.guild.id,interaction.user.id,interaction.user.id)).fetchone()
    if not r: await interaction.response.send_message("你目前單身。",ephemeral=True); return
    partner=r["user2"] if r["user1"]==interaction.user.id else r["user1"]
    await interaction.response.send_message(f"💍 你和 <@{partner}> 已結婚（{r['married_at'][:10]}）。",ephemeral=True)

@關係_group.command(name="離婚",description="解除婚姻")
async def divorce(interaction:discord.Interaction):
    if not await require_active(interaction): return
    with db() as conn: cur=conn.execute("DELETE FROM marriages WHERE guild_id=? AND (user1=? OR user2=?)",(interaction.guild.id,interaction.user.id,interaction.user.id))
    await interaction.response.send_message("已離婚，恢復單身。" if cur.rowcount else "你目前沒有結婚。",ephemeral=True)

@關係_group.command(name="拜師",description="拜成員為師")
async def mentor_request(interaction:discord.Interaction,師父:discord.Member):
    if not await require_active(interaction): return
    if 師父.id==interaction.user.id: await interaction.response.send_message("不能拜自己為師。",ephemeral=True); return
    view=discord.ui.View(timeout=None)
    view.add_item(discord.ui.Button(label="✅ 收徒",style=discord.ButtonStyle.success,custom_id=f"flame_mentor:{師父.id}:{interaction.user.id}"))
    await interaction.response.send_message(f"🎓 {師父.mention} {interaction.user.mention} 想拜你為師！",view=view)

@關係_group.command(name="師徒列表",description="看師徒關係")
async def mentor_list(interaction:discord.Interaction):
    if not await require_active(interaction): return
    with db() as conn: rows=conn.execute("SELECT * FROM mentors WHERE guild_id=? LIMIT 20",(interaction.guild.id,)).fetchall()
    text=NL.join(f"🎓 師父<@{r['mentor_id']}>・徒弟<@{r['student_id']}>" for r in rows) or "還沒有師徒。"
    await interaction.response.send_message(text,ephemeral=True)

@關係_group.command(name="好友新增",description="把成員加為好友")
async def friend_add(interaction:discord.Interaction,成員:discord.Member):
    if not await require_active(interaction): return
    with db() as conn: conn.execute("INSERT OR IGNORE INTO friends(guild_id,user_id,friend_id) VALUES(?,?,?)",(interaction.guild.id,interaction.user.id,成員.id))
    await interaction.response.send_message(f"👥 已把 {成員.mention} 加為好友。",ephemeral=True)

@關係_group.command(name="好友列表",description="看我的好友")
async def friend_list(interaction:discord.Interaction):
    if not await require_active(interaction): return
    with db() as conn: rows=conn.execute("SELECT friend_id FROM friends WHERE guild_id=? AND user_id=?",(interaction.guild.id,interaction.user.id)).fetchall()
    await interaction.response.send_message("👥 好友："+("、".join(f"<@{r['friend_id']}>" for r in rows) or "還沒有好友"),ephemeral=True)

@關係_group.command(name="黑名單新增",description="把成員加入你的黑名單")
async def blacklist_add(interaction:discord.Interaction,成員:discord.Member):
    if not await require_active(interaction): return
    with db() as conn: conn.execute("INSERT OR IGNORE INTO blacklists(guild_id,user_id,blocked_id) VALUES(?,?,?)",(interaction.guild.id,interaction.user.id,成員.id))
    await interaction.response.send_message(f"🚫 已把 {成員.mention} 加入黑名單（匿名/交易提醒會避開，Discord 本身封鎖請用右鍵封鎖）。",ephemeral=True)

@關係_group.command(name="黑名單列表",description="看我的黑名單")
async def blacklist_list(interaction:discord.Interaction):
    if not await require_active(interaction): return
    with db() as conn: rows=conn.execute("SELECT blocked_id FROM blacklists WHERE guild_id=? AND user_id=?",(interaction.guild.id,interaction.user.id)).fetchall()
    await interaction.response.send_message("🚫 黑名單："+("、".join(f"<@{r['blocked_id']}>" for r in rows) or "是空的"),ephemeral=True)

@關係_group.command(name="黑名單移除",description="把成員移出黑名單")
async def blacklist_remove(interaction:discord.Interaction,成員:discord.Member):
    if not await require_active(interaction): return
    with db() as conn: cur=conn.execute("DELETE FROM blacklists WHERE guild_id=? AND user_id=? AND blocked_id=?",(interaction.guild.id,interaction.user.id,成員.id))
    await interaction.response.send_message("已移除。" if cur.rowcount else "不在黑名單裡。",ephemeral=True)

# 檢舉 / 申訴
@關係_group.command(name="檢舉",description="檢舉成員給管理員")
async def report_user(interaction:discord.Interaction,成員:discord.Member,原因:str):
    if not await require_active(interaction): return
    with db() as conn:
        cur=conn.execute("INSERT INTO reports(guild_id,reporter_id,target_id,reason,created_at) VALUES(?,?,?,?,?)",(interaction.guild.id,interaction.user.id,成員.id,原因[:500],datetime.now(timezone.utc).isoformat()))
    row=ensure_guild(interaction.guild.id)
    ch=interaction.guild.get_channel(row["log_channel_id"]) if row["log_channel_id"] else None
    if isinstance(ch,discord.TextChannel):
        try: await ch.send(f"🚨 檢舉 #{cur.lastrowid}：{interaction.user.mention} 檢舉 {成員.mention}，原因：{原因[:500]}")
        except discord.Forbidden: pass
    await interaction.response.send_message("🚨 檢舉已送出，管理員會處理。",ephemeral=True)

@關係_group.command(name="檢舉列表",description="看檢舉清單（管理員）")
@app_commands.checks.has_permissions(moderate_members=True)
async def report_list(interaction:discord.Interaction):
    if not await require_active(interaction): return
    with db() as conn: rows=conn.execute("SELECT * FROM reports WHERE guild_id=? ORDER BY id DESC LIMIT 15",(interaction.guild.id,)).fetchall()
    text=NL.join(f"#{r['id']} <@{r['reporter_id']}> 檢舉 <@{r['target_id']}>：{r['reason'][:80]}（{r['status']}）" for r in rows) or "沒有檢舉。"
    await interaction.response.send_message("🚨 **檢舉清單**"+NL+text,ephemeral=True)

@關係_group.command(name="申訴",description="向管理員申訴處分")
async def appeal_send(interaction:discord.Interaction,內容:str):
    if not await require_active(interaction): return
    with db() as conn:
        cur=conn.execute("INSERT INTO appeals(guild_id,user_id,content,created_at) VALUES(?,?,?,?)",(interaction.guild.id,interaction.user.id,內容[:1000],datetime.now(timezone.utc).isoformat()))
    row=ensure_guild(interaction.guild.id)
    ch=interaction.guild.get_channel(row["log_channel_id"]) if row["log_channel_id"] else None
    if isinstance(ch,discord.TextChannel):
        try: await ch.send(f"📩 申訴 #{cur.lastrowid}：{interaction.user.mention}：{內容[:500]}")
        except discord.Forbidden: pass
    await interaction.response.send_message("📩 申訴已送出，管理員會查看。",ephemeral=True)

@關係_group.command(name="申訴列表",description="看申訴清單（管理員）")
@app_commands.checks.has_permissions(moderate_members=True)
async def appeal_list(interaction:discord.Interaction):
    if not await require_active(interaction): return
    with db() as conn: rows=conn.execute("SELECT * FROM appeals WHERE guild_id=? ORDER BY id DESC LIMIT 15",(interaction.guild.id,)).fetchall()
    text=NL.join(f"#{r['id']} <@{r['user_id']}>：{r['content'][:80]}（{r['status']}）" for r in rows) or "沒有申訴。"
    await interaction.response.send_message("📩 **申訴清單**"+NL+text,ephemeral=True)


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
    # 拍賣到期結標
    with db() as conn:
        due_auctions=conn.execute("SELECT * FROM auctions WHERE done=0 AND ends_at<=?",(now_utc.isoformat(),)).fetchall()
    for a in due_auctions:
        msg=await settle_auction(a)
        guild=bot.get_guild(a["guild_id"])
        if guild and is_active(ensure_guild(guild.id)):
            row=ensure_guild(guild.id); ch=guild.get_channel(row["log_channel_id"]) if row["log_channel_id"] else guild.system_channel
            if isinstance(ch,discord.TextChannel):
                try: await ch.send(msg)
                except discord.Forbidden: pass
    # 限時身分組到期收回
    with db() as conn:
        due_roles=conn.execute("SELECT * FROM temp_roles WHERE done=0 AND expires_at<=?",(now_utc.isoformat(),)).fetchall()
        for r in due_roles: conn.execute("UPDATE temp_roles SET done=1 WHERE guild_id=? AND user_id=? AND role_id=?",(r["guild_id"],r["user_id"],r["role_id"]))
    for r in due_roles:
        guild=bot.get_guild(r["guild_id"])
        if guild is None: continue
        member=guild.get_member(r["user_id"]); role=guild.get_role(r["role_id"])
        if member and role:
            try: await member.remove_roles(role,reason="限時身分組到期")
            except discord.Forbidden: pass
    # 投票抽獎開獎
    with db() as conn:
        due_pg=conn.execute("SELECT * FROM poll_giveaways WHERE done=0 AND ends_at<=?",(now_utc.isoformat(),)).fetchall()
        for pg in due_pg: conn.execute("UPDATE poll_giveaways SET done=1 WHERE poll_id=?",(pg["poll_id"],))
    for pg in due_pg:
        guild=bot.get_guild(pg["guild_id"])
        if guild is None or not is_active(ensure_guild(guild.id)): continue
        with db() as conn:
            poll=conn.execute("SELECT * FROM polls WHERE id=?",(pg["poll_id"],)).fetchone()
            voters=[r["user_id"] for r in conn.execute("SELECT user_id FROM poll_votes WHERE poll_id=?",(pg["poll_id"],)).fetchall()]
        ch=guild.get_channel(poll["channel_id"]) if poll else None
        if isinstance(ch,discord.TextChannel):
            if voters:
                winner=random.choice(voters)
                await ch.send(f"🎁 投票抽獎開獎！恭喜 <@{winner}> 得到「{pg['prize']}」！（共{len(voters)}人投票）")
            else:
                await ch.send(f"🎁 投票抽獎「{pg['prize']}」沒人投票，流標。")
    # 新聞推播（早上8點）
    if hhmm=="08:00":
        with db() as conn: nrows=conn.execute("SELECT * FROM guilds WHERE news_enabled=1 AND news_channel_id IS NOT NULL AND (news_last IS NULL OR news_last!=?)",(today,)).fetchall()
        if nrows:
            items=await fetch_news()
            for row in nrows:
                guild=bot.get_guild(row["guild_id"])
                if guild is None or not is_active(row): continue
                ch=guild.get_channel(row["news_channel_id"])
                if isinstance(ch,discord.TextChannel) and items:
                    try: await ch.send("📰 **今日新聞**\n"+"\n".join(items))
                    except discord.Forbidden: pass
                update_guild(row["guild_id"],news_last=today)
    # 個人提醒到期私訊
    with db() as conn:
        due_rem=conn.execute("SELECT * FROM reminders WHERE sent=0 AND remind_at<=?",(now_utc.isoformat(),)).fetchall()
        for r in due_rem: conn.execute("UPDATE reminders SET sent=1 WHERE id=?",(r["id"],))
    for r in due_rem:
        if not is_active(ensure_guild(r["guild_id"])): continue
        try:
            user=bot.get_user(r["user_id"]) or await bot.fetch_user(r["user_id"])
            await user.send(f"⏰ 提醒：{r['content']}")
        except discord.HTTPException:
            guild=bot.get_guild(r["guild_id"]); ch=guild.get_channel(r["channel_id"]) if guild and r["channel_id"] else None
            if isinstance(ch,discord.TextChannel):
                try: await ch.send(f"⏰ <@{r['user_id']}> 提醒：{r['content']}")
                except discord.Forbidden: pass
    # 生日祝福（早上9點）與週報（週一早上9點）
    if hhmm=="09:00":
        with db() as conn:
            bds=conn.execute("SELECT * FROM birthdays WHERE month=? AND day=? AND (last_sent_year IS NULL OR last_sent_year!=?)",
                (now_tw.month,now_tw.day,now_tw.year)).fetchall()
        for b in bds:
            guild=bot.get_guild(b["guild_id"])
            if guild is None or not is_active(ensure_guild(guild.id)): continue
            row=ensure_guild(guild.id)
            ch=guild.get_channel(row["birthday_channel_id"]) if row["birthday_channel_id"] else guild.system_channel
            if isinstance(ch,discord.TextChannel):
                try: await ch.send(f"🎂 今天是 <@{b['user_id']}> 的生日，生日快樂！🎉")
                except discord.Forbidden: pass
            with db() as conn: conn.execute("UPDATE birthdays SET last_sent_year=? WHERE guild_id=? AND user_id=?",(now_tw.year,b["guild_id"],b["user_id"]))
        if now_tw.weekday()==0:
            with db() as conn: wrows=conn.execute("SELECT * FROM guilds WHERE weekly_enabled=1 AND weekly_channel_id IS NOT NULL AND (weekly_last IS NULL OR weekly_last!=?)",(today,)).fetchall()
            for row in wrows:
                guild=bot.get_guild(row["guild_id"])
                if guild is None or not is_active(row): continue
                ch=guild.get_channel(row["weekly_channel_id"])
                if isinstance(ch,discord.TextChannel):
                    try: await ch.send(_weekly_text(guild))
                    except discord.Forbidden: pass
                update_guild(row["guild_id"],weekly_last=today)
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
