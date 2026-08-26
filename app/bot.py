#!/usr/bin/env python3
"""VulnSentinel Telegram Bot — watch Base contracts, get security alerts.

Commands:
  /start      — intro + instructions
  /watch <addr> — add a contract to your watchlist
  /list        — list your watched contracts + latest risk
  /scan <addr> — scan a contract now (public)
  /stop <addr> — stop watching a contract
  /help        — help text

Requires env: VULNSENTINEL_API=http://127.0.0.1:8186/api/v1
               BOT_TOKEN (Telegram BotFather token)
"""
import asyncio
import os
import sys

import aiohttp
from telegram import Update, BotCommand
from telegram.ext import Application, CommandHandler, ContextTypes

API = os.getenv("VULNSENTINEL_API", "http://127.0.0.1:8186/api/v1")
TOKEN = os.getenv("BOT_TOKEN", "")

if not TOKEN:
    print("FATAL: BOT_TOKEN not set", file=sys.stderr)
    sys.exit(1)


def _addr(s: str) -> str:
    return s.strip().lower()


async def _api(path: str, method: str = "GET", **kw) -> dict:
    async with aiohttp.ClientSession() as sess:
        url = f"{API}{path}"
        if method == "GET":
            async with sess.get(url, timeout=30) as r:
                return await r.json(content_type=None)
        else:
            async with sess.post(url, json=kw, timeout=30) as r:
                return await r.json(content_type=None)


def _rc(g):  # risk color
    rs = g.get("risk_score", 0) or 0
    if rs < 0.3:
        return "🟢"
    if rs < 0.6:
        return "🟡"
    return "🔴"


async def start(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
    await update.message.reply_text(
        "🛡️ VulnSentinel — Post-Deploy Security Intelligence for Base\n\n"
        "Watch your deployed contracts and get alerted the moment a new "
        "vulnerability or risk change is detected.\n\n"
        "Commands:\n"
        "/watch 0xADDR — watch a contract\n"
        "/scan 0xADDR — scan one now (public)\n"
        "/list — your watchlist\n"
        "/stop 0xADDR — stop watching\n\n"
        "Powered by Telegraph Protocol miners · Telegraph Hackathon Season I"
    )


async def scan(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
    if not ctx.args:
        await update.message.reply_text("Usage: /scan 0xADDR")
        return
    addr = _addr(ctx.args[0])
    await update.message.reply_text(f"🔍 Scanning {addr}… (a few seconds)")
    try:
        res = await _api("/scan", method="POST", address=addr, chain_id=8453)
    except Exception as e:
        await update.message.reply_text(f"❌ Error: {e}")
        return
    rs = res.get("risk_score", 0) or 0
    rating = res.get("rating", "n/a")
    sc = res.get("severity_counts", {})
    findings = res.get("findings", [])
    msg = (
        f"{_rc(res)} {addr}\n"
        f"Risk score: {rs:.2f} · Rating: {rating}\n"
        f"Severity: {sc.get('high',0)}H / {sc.get('medium',0)}M / {sc.get('low',0)}L\n"
        f"Findings: {len(findings)}\n\n"
        f"{res.get('summary','')[:300]}"
    )
    await update.message.reply_text(msg)


async def watch(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
    if not ctx.args:
        await update.message.reply_text("Usage: /watch 0xADDR")
        return
    addr = _addr(ctx.args[0])
    uid = str(update.effective_user.id)
    try:
        res = await _api("/watchlist/add", method="POST",
                         address=addr, chain_id=8453, added_by=uid)
    except Exception as e:
        await update.message.reply_text(f"❌ Error: {e}")
        return
    rs = res.get("risk_score", 0) or 0
    await update.message.reply_text(
        f"✅ Watching {addr}\nCurrent risk: {_rc(res)} {rs:.2f}\n"
        f"We'll alert you on risk changes and new critical findings."
    )


async def stop(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
    if not ctx.args:
        await update.message.reply_text("Usage: /stop 0xADDR")
        return
    addr = _addr(ctx.args[0])
    try:
        async with aiohttp.ClientSession() as sess:
            async with sess.delete(f"{API}/watchlist/{addr}", timeout=30) as r:
                await r.json(content_type=None)
    except Exception as e:
        await update.message.reply_text(f"❌ Error: {e}")
        return
    await update.message.reply_text(f"🛑 Stopped watching {addr}")


async def list_cmd(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
    uid = str(update.effective_user.id)
    try:
        res = await _api(f"/watchlist?added_by={uid}")
    except Exception as e:
        await update.message.reply_text(f"❌ Error: {e}")
        return
    items = res if isinstance(res, list) else res.get("items", [])
    if not items:
        await update.message.reply_text("No watched contracts. Add one with /watch 0xADDR")
        return
    lines = ["📋 Your watchlist:\n"]
    for it in items:
        rs = it.get("risk_score", 0) or 0
        rating = it.get("rating", "n/a")
        lines.append(f"{_rc(it)} {it['address']} — {rs:.2f} ({rating})")
    await update.message.reply_text("\n".join(lines))


async def help_cmd(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
    await update.message.reply_text(
        "Commands:\n"
        "/watch 0xADDR — watch a contract\n"
        "/scan 0xADDR — scan one now\n"
        "/list — your watchlist\n"
        "/stop 0xADDR — stop watching\n"
        "/help — this help"
    )


async def post_init(app: Application) -> None:
    await app.bot.set_my_commands([
        BotCommand("start", "Start VulnSentinel"),
        BotCommand("scan", "Scan a contract now"),
        BotCommand("watch", "Watch a contract"),
        BotCommand("list", "List watchlist"),
        BotCommand("stop", "Stop watching"),
        BotCommand("help", "Help"),
    ])


def main() -> None:
    app = Application.builder().token(TOKEN).post_init(post_init).build()
    app.add_handler(CommandHandler("start", start))
    app.add_handler(CommandHandler("scan", scan))
    app.add_handler(CommandHandler("watch", watch))
    app.add_handler(CommandHandler("stop", stop))
    app.add_handler(CommandHandler("list", list_cmd))
    app.add_handler(CommandHandler("help", help_cmd))
    print("VulnSentinel bot polling…")
    app.run_polling()


if __name__ == "__main__":
    main()