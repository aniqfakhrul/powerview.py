#!/usr/bin/env python3
import sys
from powerview.utils.colors import Theme, supports_color, terminal_columns

RL_START = "\001"
RL_END = "\002"

_NARROW_WIDTH = 72


def _rl(escape):
    """Wrap an ANSI escape in readline invisible markers so it doesn't
    count toward the visible prompt width (prevents line-wrap glitches)."""
    return f"{RL_START}{escape}{RL_END}"


def _paint(text, *codes, enabled=True):
    """Style prompt text with readline-safe ANSI markers when enabled."""
    if not enabled or not codes or not text:
        return text
    return f"{_rl(''.join(codes))}{text}{_rl(Theme.RESET)}"


def _safe(callable_obj, default=None):
    try:
        return callable_obj()
    except Exception:
        return default


def _format_duration(seconds):
    if seconds is None or seconds < 0:
        return None
    if seconds < 1.0:
        return f"{round(seconds * 1000)}ms"
    if seconds < 60.0:
        return f"{seconds:.2f}s"
    minutes, secs = divmod(int(seconds), 60)
    return f"{minutes}m{secs:02d}s"


def _format_meta(last_count, last_duration):
    parts = []
    if last_count is not None:
        unit = "row" if last_count == 1 else "rows"
        parts.append(f"{last_count} {unit}")
    duration_text = _format_duration(last_duration)
    if duration_text:
        parts.append(duration_text)
    return " · ".join(parts)


def get_prompt(
    powerview,
    current_target_domain=None,
    using_cache=False,
    args=None,
    last_status=True,
    last_duration=None,
    last_count=None,
    color=None,
):
    use_color = supports_color(sys.stdout, force=color)

    init_proto = _safe(lambda: powerview.conn.get_proto(), "LDAP") or "LDAP"
    server_dns = _safe(lambda: powerview.get_server_dns(), "<server>") or "<server>"
    nameserver = _safe(lambda: powerview.conn.get_nameserver(), None)
    obfuscate = bool(_safe(lambda: powerview.conn.obfuscation is not None, False))

    cur_user = getattr(powerview, 'whoami', '') or ''

    mcp_running = False
    web_running = False
    if args:
        if getattr(args, 'mcp', False) and hasattr(powerview, 'mcp_server'):
            mcp_running = bool(_safe(lambda: powerview.mcp_server.get_status(), False))
        if getattr(args, 'web', False) and hasattr(powerview, 'api_server'):
            web_running = bool(_safe(lambda: powerview.api_server.get_status(), False))

    channel_binding_active = bool(getattr(powerview.conn, 'channel_binding_active', False))
    ldap_signing_active = bool(getattr(powerview.conn, 'sign_and_seal_active', False))

    proto_upper = str(init_proto).upper()
    proto_parts = [proto_upper]
    if channel_binding_active:
        proto_parts.append("CBT")
    if ldap_signing_active:
        proto_parts.append("SIGN")
    proto_text = "·".join(proto_parts)
    protected_channel = (
        "LDAPS" in proto_upper
        or "ADWS" in proto_upper
        or channel_binding_active
        or ldap_signing_active
    )
    proto_color = Theme.SUCCESS if protected_channel else Theme.WARNING
    proto_styled = _paint(proto_text, Theme.BOLD, proto_color, enabled=use_color)

    server_styled = _paint(str(server_dns), Theme.ACCENT, enabled=use_color)
    sep = _paint(" · ", Theme.CHROME, enabled=use_color)
    arrow_color = Theme.SUCCESS if last_status else Theme.DANGER
    chevron = _paint("❯", Theme.BOLD, arrow_color, enabled=use_color)

    width = terminal_columns(fallback=100)

    if width < _NARROW_WIDTH:
        compact_parts = [proto_styled, server_styled]
        if cur_user:
            compact_parts.append(cur_user)
        if obfuscate:
            compact_parts.append(_paint("OBF", Theme.TYPE_OTHER, enabled=use_color))
        if current_target_domain:
            compact_parts.append(_paint(f"→ {current_target_domain}", Theme.BOLD, Theme.DANGER, enabled=use_color))
        if using_cache:
            compact_parts.append(_paint("cached", Theme.WARNING, enabled=use_color))
        return f"{' '.join(compact_parts)} {chevron} "

    primary = [proto_styled, server_styled]
    if cur_user:
        primary.append(cur_user)
    if nameserver:
        primary.append(_paint(f"ns:{nameserver}", Theme.MUTED, enabled=use_color))

    badges = []
    if obfuscate:
        badges.append(_paint("OBF", Theme.TYPE_OTHER, enabled=use_color))
    if mcp_running:
        badges.append(_paint("mcp", Theme.TYPE_OTHER, enabled=use_color))
    if web_running:
        web_host = _safe(lambda: powerview.api_server.host, "127.0.0.1")
        web_port = _safe(lambda: powerview.api_server.port, 5000)
        badges.append(_paint(f"web:{web_host}:{web_port}", Theme.TYPE_DOMAIN, enabled=use_color))
    if current_target_domain:
        badges.append(_paint(f"→ {current_target_domain}", Theme.BOLD, Theme.DANGER, enabled=use_color))
    if using_cache:
        badges.append(_paint("cached", Theme.WARNING, enabled=use_color))

    meta_text = _format_meta(last_count, last_duration)
    if meta_text:
        badges.append(_paint(meta_text, Theme.MUTED, enabled=use_color))

    header = sep.join(primary)
    if badges:
        header = f"{header}  {'  '.join(badges)}"

    top_corner = _paint("╭─ ", Theme.CHROME, enabled=use_color)
    bot_corner = _paint("╰─", Theme.CHROME, enabled=use_color)
    return f"{top_corner}{header}\n{bot_corner}{chevron} "
