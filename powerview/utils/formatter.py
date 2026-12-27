#!/usr/bin/env python3
from powerview.utils.colors import bcolors, Theme, supports_color, style, terminal_columns
from powerview.utils.logging import LOG
from powerview.utils.helpers import ANSI_ESCAPE_RE, is_dn, strip_ansi, convert_to_json_serializable
from powerview.utils.constants import TABLE_FMT_MAP

import ldap3
from ldap3.core.exceptions import LDAPInvalidDnError
from ldap3.utils.dn import parse_dn
import json
import re
import logging
import base64
import datetime
import sys
import textwrap
from tabulate import tabulate as table
from io import StringIO
import csv
from collections.abc import Mapping

_RELATIVE_TIME_RE = re.compile(
    r'^(.+?)\s(\((?:today|in [^()]+|[^()]+ ago)\))$'
)
_TRUNCATED_LIST_RE = re.compile(
    r'^\.\.\.\s*\(truncated,\s*\d+\s+of\s+(\d+)\s+items\s+shown\)$'
)

_TITLE_KEYS = (
    'sAMAccountName',
    'displayName',
    'GPODisplayName',
    'cn',
    'name',
    'dNSHostName',
    'Template Name',
    'CA Name',
    'ServiceName',
    'ImageName',
    'ComputerName',
    'Host Name',
    'Hostname',
    'SourceName',
    'MemberName',
    'Partner',
    'Trust',
    'TargetName',
    'UserName',
    'TargetUserName',
    'GroupName',
    'ShareName',
    'ProcessName',
    'SessionName',
    'Channel',
    'Publisher',
    'Identity',
    'Target',
    'Computer',
    'TargetDN',
    'distinguishedName',
    'ObjectDN',
    'Owner',
)

_FLAG_KEYS = frozenset({
    'useraccountcontrol',
    'sourceaccountcontrol',
    'delegatedaccountcontrol',
    'msds-supportedencryptiontypes',
})
_DANGER_FLAGS = frozenset({
    'DONT_REQ_PREAUTH',
    'TRUSTED_FOR_DELEGATION',
    'TRUSTED_TO_AUTH_FOR_DELEGATION',
    'PASSWD_NOTREQD',
    'ENCRYPTED_TEXT_PWD_ALLOWED',
    'USE_DES_KEY_ONLY',
    'DES-CBC-CRC',
    'DES-CBC-MD5',
})
_WARNING_FLAGS = frozenset({
    'ACCOUNTDISABLE',
    'LOCKOUT',
    'PASSWORD_EXPIRED',
    'DONT_EXPIRE_PASSWORD',
    'RC4-HMAC',
})
_GOOD_FLAGS = frozenset({
    'SMARTCARD_REQUIRED',
    'NOT_DELEGATED',
})

_RIGHTS_KEYS = frozenset({
    'activedirectoryrights',
    'accessmask',
})
_DANGER_RIGHTS = frozenset({
    'genericall',
    'writedacl',
    'writeowner',
    'allextendedrights',
    'user-force-change-password',
    'ds-replication-get-changes-all',
    'ds-replication-get-changes',
    'ds-replication-get-changes-in-filtered-set',
})
_WARNING_RIGHTS = frozenset({
    'genericwrite',
    'writeproperty',
    'extendedright',
    'self',
    'self-membership',
    'createchild',
    'deletechild',
    'deletetree',
})

_STATUS_KEYS = frozenset({
    'enabled',
    'isenabled',
    'status',
    'state',
    'accountactive',
    'authenticated',
    'protectedfromaccidentaldeletion',
    'enforced',
    'linkenabled',
    'managerapproval',
    'requiresmanagerapproval',
    'cleared',
    'parseerror',
})
_STATUS_SUCCESS = frozenset({'true', 'enabled', 'active', 'connected', 'running', 'alive', 'yes'})
_STATUS_MUTED = frozenset({'false', 'disabled', 'inactive', 'disconnected', 'no'})
_STATUS_DANGER = frozenset({'stopped', 'dead', 'locked', 'expired', 'error', 'failed', 'down'})

# Security-critical columns must never be hidden behind "+N more" or line caps.
_NO_COMPACT_TABLE_KEYS = _FLAG_KEYS | _RIGHTS_KEYS | frozenset({'vulnerabilities'})


def _wrap_ansi(text, limit):
    """Wrap *text* to *limit* visible columns while preserving ANSI SGR codes."""
    if not text:
        return [""]

    # Normalize CRLF / stray CR so terminal output never overwrites the key column.
    if '\r' in text:
        text = text.replace('\r\n', '\n').replace('\r', '\n')

    # Fast path for plain strings without ANSI sequences.
    if '\x1b[' not in text:
        result = []
        for paragraph in text.splitlines():
            if not paragraph or limit <= 0 or len(paragraph) <= limit:
                result.append(paragraph)
            elif not paragraph.strip():
                result.append(paragraph)
            else:
                result.extend(
                    textwrap.wrap(
                        paragraph,
                        width=limit,
                        break_long_words=True,
                        break_on_hyphens=False,
                        replace_whitespace=False,
                        drop_whitespace=True,
                    ) or [paragraph]
                )
        return result or [""]

    if limit <= 0:
        return text.splitlines() or [text]

    tokens = []
    pos = 0
    for match in ANSI_ESCAPE_RE.finditer(text):
        if match.start() > pos:
            tokens.append((False, text[pos:match.start()]))
        tokens.append((True, match.group(0)))
        pos = match.end()
    if pos < len(text):
        tokens.append((False, text[pos:]))

    lines = []
    cur = []
    cur_len = 0
    active_sgr = []
    last_space_idx = None
    last_space_sgr = None

    def flush_line(chunks, sgr_state):
        rendered = "".join(chunks).rstrip(" ")
        if sgr_state and rendered and not rendered.endswith(Theme.RESET):
            rendered += Theme.RESET
        lines.append(rendered)

    for is_escape, tok in tokens:
        if is_escape:
            if tok in ('\x1b[0m', '\x1b[m'):
                active_sgr.clear()
            else:
                active_sgr.append(tok)
            cur.append(tok)
            continue

        for ch in tok:
            if ch == '\n':
                flush_line(cur, active_sgr)
                cur = ["".join(active_sgr)] if active_sgr else []
                cur_len = 0
                last_space_idx = None
                last_space_sgr = None
                continue
            if ch == ' ' and cur_len == 0:
                continue
            if cur_len >= limit:
                if last_space_idx is not None:
                    before = cur[:last_space_idx]
                    after = cur[last_space_idx + 1:]
                    flush_line(before, last_space_sgr)
                    reopen = "".join(last_space_sgr) if last_space_sgr else ""
                    cur = ([reopen] if reopen else []) + after
                    cur_len = len(strip_ansi("".join(after)))
                    last_space_idx = None
                    last_space_sgr = None
                    if ch == ' ' and cur_len == 0:
                        continue
                else:
                    flush_line(cur, active_sgr)
                    cur = ["".join(active_sgr)] if active_sgr else []
                    cur_len = 0
                    last_space_idx = None
                    last_space_sgr = None
                    if ch == ' ':
                        continue
            if ch == ' ':
                last_space_idx = len(cur)
                last_space_sgr = list(active_sgr)
            cur.append(ch)
            cur_len += 1

    if cur or not lines:
        rendered = "".join(cur)
        if active_sgr and rendered and not rendered.endswith(Theme.RESET):
            rendered += Theme.RESET
        lines.append(rendered)

    return lines


class FORMATTER:
    def __init__(self, pv_args, config=None, color=None):
        self.__newline = '\n'
        self.args = pv_args
        self._explicit_wrap_length = bool(config and 'wrap_length' in config)
        self._styled = supports_color(sys.stdout, force=color)
        
        # Default configuration
        self.config = {
            'wrap_length': 100,            # Text wrap length for large values
            'attr_spacing': 28,            # Default attribute name spacing
            'max_entries': 1000,           # Maximum entries before pagination
            'date_format': '%m/%d/%Y %I:%M:%S %p',  # Format for datetime values
            'binary_format': 'base64',     # Format for binary data (base64, hex)
            'padding': 5,                  # Extra padding for attribute names
            'nested_indent': 3,            # Indentation for nested values
            'max_list_items': 100,         # Maximum items to show in lists
            'table_max_cell_lines': 4,     # Maximum list lines per cell in TTY table view
            'table_max_wrapped_lines': 12, # Maximum wrapped lines per cell in TTY table view
            'table_format': 'simple',      # Default table format
            'csv_quote_all': True,         # Quote all CSV fields
            'show_empty_values': False,    # Show attributes with empty values
            'truncate_long_values': True,  # Truncate very long values
            'max_value_length': 1000       # Maximum value length before truncation
        }
        
        # Override with user config if provided
        if config:
            self.config.update(config)
            
        # Initialize format cache
        self._format_cache = {}
        self.last_results_from_cache = False

    def count(self, entries):
        print(len(entries))

    @classmethod
    def count_entries(cls, entries, select=None):
        """Count displayable rows or ACEs for REPL prompt feedback."""
        if not isinstance(entries, list):
            return None
        if isinstance(select, int):
            entries = cls.slice_entries(entries, select)
        if entries and any(cls._is_acl(entry) for entry in entries):
            return sum(len(cls._records(entry)) for entry in entries)
        return len(entries)

    @staticmethod
    def normalize_select(select):
        """Normalise -Select into None | int (row limit) | list[str] (names).

        Most subparsers run the value through Helper.parse_select, but callers
        may still hand us a raw string, so normalise defensively. `is None` is
        used deliberately rather than truthiness: -Select 0 is a real limit
        meaning "no rows", not "no selection".
        """
        if select is None:
            return None
        if isinstance(select, bool):
            return None
        if isinstance(select, int):
            return select
        if isinstance(select, str):
            names = [part.strip() for part in select.split(',') if part.strip()]
            return names or None
        if isinstance(select, (list, tuple)):
            names = [str(part).strip() for part in select if str(part).strip()]
            return names or None
        return None

    @staticmethod
    def slice_entries(entries, limit):
        """Apply an integer -Select as a row limit.

        For ACL results (`attributes` is a list of ACE dicts) the limit applies
        to each entry's ACE list, matching print_index. Wrappers are copied so
        the caller's entries -- which may be shared with the query cache -- are
        never mutated.
        """
        if not isinstance(entries, list):
            return entries
        sliced = []
        for entry in entries:
            if isinstance(entry, dict) and isinstance(entry.get("attributes"), list):
                trimmed = dict(entry)
                trimmed["attributes"] = entry["attributes"][:limit]
                sliced.append(trimmed)
            else:
                sliced.append(entry)
        return sliced[:limit]

    @staticmethod
    def normalize_json_result(entries, json_mode):
        """Return a renderable JSON result and whether the command failed.

        Query methods use an empty list for a successful query with no matches,
        while ``None`` means the command could not produce a result (for
        example, because name resolution or an RPC connection failed).  JSON
        callers still receive a valid empty document, and the command loop uses
        the failure marker to return a non-zero status in one-shot mode.
        """
        if json_mode and entries is None:
            return [], True
        return entries, False

    def resolve_table_format(self):
        """Resolve -TableView into a tabulate/handled format name."""
        table_format = self.args.tableview if hasattr(self.args, 'tableview') else self.config['table_format']
        return TABLE_FMT_MAP.get(table_format, "simple")

    @staticmethod
    def _pad_visible(text, width, align="left"):
        vis_len = len(strip_ansi(text))
        pad = max(0, width - vis_len)
        if align == "right":
            return f"{' ' * pad}{text}"
        if align == "center":
            left = pad // 2
            return f"{' ' * left}{text}{' ' * (pad - left)}"
        return f"{text}{' ' * pad}"

    @staticmethod
    def _budget_column_widths(natural, min_widths, available):
        widths = list(natural)
        if sum(widths) <= available:
            return widths
        if len(widths) == 1:
            return [max(1, available)]

        while sum(widths) > available:
            shrinkable = [i for i, w in enumerate(widths) if w > min_widths[i]]
            if not shrinkable:
                break
            hi = max(widths[i] for i in shrinkable)
            at_hi = [i for i in shrinkable if widths[i] == hi]
            below_hi = [widths[i] for i in shrinkable if widths[i] < hi]
            floor = max(below_hi + [min_widths[i] for i in at_hi])
            excess = sum(widths) - available
            drop = min(hi - floor, (excess + len(at_hi) - 1) // len(at_hi))
            if drop <= 0:
                break
            for idx in at_hi:
                step = min(drop, widths[idx] - min_widths[idx], sum(widths) - available)
                if step > 0:
                    widths[idx] -= step
                if sum(widths) <= available:
                    break
        return widths

    def _table_hint_flags(self):
        """Return (supports_select, supports_nowrap) for the active command."""
        module = getattr(self.args, 'module', None)
        if isinstance(module, str) and module:
            from powerview.utils.completer import COMMANDS
            mod_cf = module.casefold()
            for cmd, flags in COMMANDS.items():
                if cmd.casefold() == mod_cf:
                    lower_flags = {f.casefold() for f in flags}
                    return ('-select' in lower_flags, '-nowrap' in lower_flags)
            return (False, False)
        return (hasattr(self.args, 'select'), hasattr(self.args, 'nowrap'))

    def _format_table_styled(self, entries: list, headers: list, align: str = None):
        headers = list(headers) if headers else []
        num_cols = max(len(headers), max((len(row) for row in entries), default=0))
        if num_cols == 0:
            return ""

        col_headers = [str(headers[i]) if i < len(headers) else "" for i in range(num_cols)]
        nowrap = bool(getattr(self.args, "nowrap", False))
        max_cell_lines = self.config.get('table_max_cell_lines', 4)
        max_wrapped_lines = self.config.get('table_max_wrapped_lines', 12)
        col_gap = 2
        gap_str = " " * col_gap
        cell_align = align if align in ("left", "right", "center") else "left"

        # Prepare semantically styled cell line lists per row.
        styled_rows = []
        col_compacted = [False] * num_cols
        for row in entries:
            styled_row = []
            for col_idx in range(num_cols):
                raw_val = row[col_idx] if col_idx < len(row) else ""
                text = "" if raw_val is None else str(raw_val)
                text = text.replace("\r\n", "\n").replace("\r", "\n")
                raw_lines = text.split("\n")
                if not any(line.strip() for line in raw_lines):
                    styled_row.append([style("·", Theme.MUTED)])
                    continue

                header_key = col_headers[col_idx]
                protect_cell = header_key.casefold() in _NO_COMPACT_TABLE_KEYS
                compacted_suffix = None
                if not nowrap and not protect_cell and max_cell_lines and len(raw_lines) > max_cell_lines:
                    total_items = len(raw_lines)
                    trunc_match = _TRUNCATED_LIST_RE.match(raw_lines[-1].strip())
                    if trunc_match:
                        total_items = int(trunc_match.group(1))
                    extra = total_items - max_cell_lines
                    raw_lines = raw_lines[:max_cell_lines]
                    if extra > 0:
                        compacted_suffix = style(f"+{extra} more", Theme.MUTED, Theme.ITALIC)
                        col_compacted[col_idx] = True

                cell_lines = [self._style_value(header_key, line) for line in raw_lines]
                if compacted_suffix is not None:
                    cell_lines.append(compacted_suffix)
                styled_row.append(cell_lines)
            styled_rows.append(styled_row)

        natural = []
        for col_idx in range(num_cols):
            max_w = len(strip_ansi(col_headers[col_idx]))
            for row in styled_rows:
                for line in row[col_idx]:
                    w = len(strip_ansi(line))
                    if w > max_w:
                        max_w = w
            natural.append(max(1, max_w))

        shown_cols = num_cols
        hidden_cols = 0
        if nowrap:
            col_widths = natural
        else:
            term_width = terminal_columns(fallback=100)
            min_widths = [min(natural[i], 24) for i in range(num_cols)]
            shown_cols = 0
            used = 0
            for i in range(num_cols):
                needed = min_widths[i] + (col_gap if shown_cols > 0 else 0)
                if shown_cols > 0 and used + needed > term_width:
                    break
                used += needed
                shown_cols += 1
            shown_cols = max(1, shown_cols)
            hidden_cols = num_cols - shown_cols

            col_headers = col_headers[:shown_cols]
            natural = natural[:shown_cols]
            min_widths = min_widths[:shown_cols]
            col_compacted = col_compacted[:shown_cols]
            styled_rows = [row[:shown_cols] for row in styled_rows]

            available = max(1, term_width - col_gap * (shown_cols - 1))
            col_widths = self._budget_column_widths(natural, min_widths, available)

        any_compacted = any(col_compacted)

        # Wrap headers and cells to budgeted widths.
        wrapped_headers = [
            _wrap_ansi(col_headers[i], col_widths[i]) if not nowrap else (col_headers[i].splitlines() or [""])
            for i in range(shown_cols)
        ]
        wrapped_rows = []
        for row in styled_rows:
            wrapped_row = []
            for i in range(shown_cols):
                if nowrap:
                    wrapped_row.append(row[i])
                else:
                    lines = []
                    for line in row[i]:
                        lines.extend(_wrap_ansi(line, col_widths[i]))
                    protect_cell = col_headers[i].casefold() in _NO_COMPACT_TABLE_KEYS
                    if not protect_cell and max_wrapped_lines and len(lines) > max_wrapped_lines:
                        keep = max(1, max_wrapped_lines - 1)
                        extra_lines = len(lines) - keep
                        unit = "line" if extra_lines == 1 else "lines"
                        suffix = f"… (+{extra_lines} {unit})"
                        if len(suffix) > col_widths[i]:
                            suffix = f"… +{extra_lines}"
                        if len(suffix) > col_widths[i]:
                            suffix = suffix[:col_widths[i]]
                        lines = lines[:keep] + [style(suffix, Theme.MUTED, Theme.ITALIC)]
                        any_compacted = True
                    wrapped_row.append(lines or [""])
            wrapped_rows.append(wrapped_row)

        # Tighten widths to actual rendered content after word wrapping.
        final_widths = []
        for i in range(shown_cols):
            w = max((len(strip_ansi(line)) for line in wrapped_headers[i]), default=1)
            for row in wrapped_rows:
                for line in row[i]:
                    lw = len(strip_ansi(line))
                    if lw > w:
                        w = lw
            final_widths.append(max(1, min(w, col_widths[i]) if not nowrap else w))

        out_lines = []
        has_headers = any(h.strip() for h in col_headers)
        if has_headers:
            header_height = max(len(h) for h in wrapped_headers)
            for line_idx in range(header_height):
                parts = []
                for col_idx in range(shown_cols):
                    h_text = wrapped_headers[col_idx][line_idx] if line_idx < len(wrapped_headers[col_idx]) else ""
                    styled_h = style(h_text, Theme.BOLD) if h_text else ""
                    parts.append(self._pad_visible(styled_h, final_widths[col_idx], "left"))
                out_lines.append(gap_str.join(parts).rstrip())
            out_lines.append(
                gap_str.join(style("─" * final_widths[i], Theme.HAIRLINE) for i in range(shown_cols))
            )

        total_width = sum(final_widths) + col_gap * (shown_cols - 1)
        row_sep = style("─" * total_width, Theme.HAIRLINE)
        prev_height = 1

        for row_idx, row in enumerate(wrapped_rows):
            row_height = max(len(cell) for cell in row)
            if row_idx > 0 and (row_height > 1 or prev_height > 1):
                out_lines.append(row_sep)
            prev_height = row_height
            for line_idx in range(row_height):
                parts = []
                for col_idx in range(shown_cols):
                    cell_text = row[col_idx][line_idx] if line_idx < len(row[col_idx]) else ""
                    parts.append(self._pad_visible(cell_text, final_widths[col_idx], cell_align))
                out_lines.append(gap_str.join(parts).rstrip())

        footer_parts = []
        if wrapped_rows:
            row_word = "row" if len(wrapped_rows) == 1 else "rows"
            footer_parts.append(f"{len(wrapped_rows)} {row_word}")
        supports_select, supports_nowrap = self._table_hint_flags()
        if hidden_cols > 0:
            if supports_select and supports_nowrap:
                hint = " (use -Select or -NoWrap)"
            elif supports_nowrap:
                hint = " (use -NoWrap)"
            elif supports_select:
                hint = " (use -Select)"
            else:
                hint = ""
            footer_parts.append(f"showing {shown_cols} of {num_cols} columns{hint}")
        elif any_compacted and supports_nowrap:
            footer_parts.append("use -NoWrap to expand")
        if self.last_results_from_cache:
            footer_parts.append("cached")
        if footer_parts:
            out_lines.append("")
            out_lines.append(style(" · ".join(footer_parts), Theme.MUTED))

        return "\n".join(out_lines)

    def print_table(self, entries: list, headers: list, align: str = None):
        table_format = self.resolve_table_format()

        filtered_entries = [entry for entry in entries if not all(e == '' for e in entry)]
        print()
        if table_format == "json":
            # Flat contract: one object per row, all values already stringified
            # by format_value_by_type(). Strip presentation-only ANSI sequences
            # at the JSON boundary without changing csv/md/html/latex output.
            header_list = list(headers) if headers else []
            rows = []
            for row in filtered_entries:
                rows.append({
                    header_list[i]: strip_ansi(cell)
                    for i, cell in enumerate(row)
                    if i < len(header_list)
                })
            table_res = json.dumps(rows, indent=2, ensure_ascii=False)
            file_res = table_res
        elif table_format == "csv":
            output = StringIO()
            csv_writer = csv.writer(output, quoting=csv.QUOTE_ALL if self.config['csv_quote_all'] else csv.QUOTE_MINIMAL)
            if headers:
                csv_writer.writerow(headers)
            csv_writer.writerows(filtered_entries)
            table_res = output.getvalue()
            output.close()
            file_res = table_res
        elif self._styled and table_format == "simple":
            table_res = self._format_table_styled(filtered_entries, headers, align=align)
            file_res = None
            if getattr(self.args, "outfile", None):
                file_res = strip_ansi(
                    table(
                        filtered_entries,
                        headers,
                        numalign="left" if not align else align,
                        tablefmt="simple"
                    )
                )
        else:
            table_res = table(
                filtered_entries,
                headers,
                numalign="left" if not align else align,
                tablefmt=table_format
            )
            file_res = strip_ansi(table_res) if table_format == "simple" else table_res
        if getattr(self.args, "outfile", None) and file_res is not None:
            LOG.write_to_file(self.args.outfile, file_res)
        print(table_res)
        print()

    def _entry_to_json(self, entry):
        """Map one result entry onto its JSON representation.

        Handles every shape the text formatter accepts: ldap3 Entry objects,
        dict / CaseInsensitiveDict attributes, ACL wrappers whose attributes
        are a list of ACE dicts, and bare strings.
        """
        if isinstance(entry, ldap3.abstract.entry.Entry):
            # NOT entry_to_json(): ldap3's format_json() pre-serialises values,
            # rendering datetimes as str() instead of ISO-8601 and wrapping
            # non-UTF-8 bytes in a tagged {"encoded": ...} object. Both break
            # the documented encoding contract, so read the raw values instead.
            return {"dn": entry.entry_dn, "attributes": entry.entry_attributes_as_dict}

        if isinstance(entry, str):
            return entry

        if not isinstance(entry, dict):
            return entry

        result = {"dn": entry.get("dn"), "attributes": entry.get("attributes")}
        if "from_cache" in entry:
            result["from_cache"] = entry["from_cache"]
        return result

    @staticmethod
    def _project_attributes(attributes, names):
        """Select `names` from one attribute mapping, case-insensitively.

        Keys keep the spelling the server returned (sAMAccountName), not the
        spelling typed into -Select, so output is stable regardless of how the
        flag was written.
        """
        lookup = {str(key).casefold(): key for key in attributes.keys()}
        projected = {}
        for name in names:
            actual = lookup.get(str(name).casefold())
            if actual is None:
                continue
            # The key lookup above distinguishes a missing attribute from an
            # explicitly null value. Preserve the latter as JSON null.
            projected[actual] = attributes[actual]
        return projected

    def _project_entry(self, entry, names):
        """Project a single entry onto the named attributes, case-insensitively.

        Copies wrappers and ACE dicts: the caller's entries may be shared with
        the query cache and must never be mutated.
        """
        if not isinstance(entry, dict):
            return entry
        attributes = entry.get("attributes")
        if isinstance(attributes, list):
            projected = [self._project_attributes(ace, names)
                         for ace in attributes if isinstance(ace, dict)]
        elif isinstance(attributes, (dict, ldap3.utils.ciDict.CaseInsensitiveDict)):
            projected = self._project_attributes(attributes, names)
        else:
            return entry
        copied = dict(entry)
        copied["attributes"] = projected
        return copied

    def print_json(self, entries):
        """Render results as a single structured JSON document on stdout."""
        if entries is None:
            entries = []
        if not isinstance(entries, list):
            entries = [entries]

        select = self.normalize_select(getattr(self.args, "select", None))
        if isinstance(select, int):
            entries = self.slice_entries(entries, select)

        payload = []
        for entry in entries:
            # Normalise first: _project_entry only understands dicts, so an
            # ldap3 Entry projected before conversion would keep every attribute.
            normalized = self._entry_to_json(entry)
            if isinstance(select, list) and isinstance(normalized, dict):
                normalized = self._project_entry(normalized, select)
            payload.append(normalized)

        # Convert explicitly rather than leaning on json.dumps(default=...):
        # default= is only consulted for types json cannot handle, so a missed
        # bytes value would be str()'d into "b'\x01'" instead of base64.
        payload = convert_to_json_serializable(payload)
        document = json.dumps(payload, indent=2, ensure_ascii=False,
                              default=self._json_fallback)

        if getattr(self.args, "outfile", None):
            # One write for the whole document: LOG.write_to_file appends and
            # adds a newline per call, so per-line writes would emit invalid JSON.
            LOG.write_to_file(self.args.outfile, document)
        print(document)

    @staticmethod
    def _json_fallback(obj):
        """Last-resort guard; convert_to_json_serializable should handle everything."""
        logging.warning("Unserializable value of type %s in JSON output", type(obj).__name__)
        return str(obj)

    WHERE_PATTERN = re.compile(
        r' (?:contains|contain|contai|conta|cont|con|equal|equa|equ|eq|match|matc|mat|not) | != |!=| = |='
        , re.IGNORECASE
    )

    def _emit(self, line="", file_line=None):
        if getattr(self.args, "outfile", None) and file_line is not False:
            raw = line if file_line is None else file_line
            LOG.write_to_file(self.args.outfile, strip_ansi(raw))
        print(line)

    def _warn_if_cached(self, entries):
        first = entries[0] if entries else None
        self.last_results_from_cache = isinstance(first, dict) and bool(first.get('from_cache', False))
        if self.last_results_from_cache:
            logging.warning("[Formatter] Results from cache. Use 'Clear-Cache' or '-NoCache' to refresh.")

    @staticmethod
    def _normalize_entry(entry):
        if isinstance(entry, ldap3.abstract.entry.Entry):
            return json.loads(entry.entry_to_json())
        return entry

    @staticmethod
    def _records(entry):
        """Return the attribute mappings of an entry: one per ACE, or the object's own."""
        attributes = entry.get("attributes") if isinstance(entry, dict) else None
        if isinstance(attributes, list):
            return [ace for ace in attributes if isinstance(ace, Mapping)]
        if isinstance(attributes, Mapping):
            return [attributes]
        return []

    @staticmethod
    def _is_acl(entry):
        return isinstance(entry, dict) and isinstance(entry.get("attributes"), list)

    @staticmethod
    def _lookup(record, name):
        wanted = str(name).casefold()
        for key in record.keys():
            if str(key).casefold() == wanted:
                return True, record[key]
        return False, None

    def _width(self, keys):
        return max((len(str(key)) for key in keys), default=0) + self.config['padding']

    def _format_item(self, item):
        if item is None:
            return ""
        if isinstance(item, datetime.datetime):
            return item.strftime(self.config['date_format'])
        if isinstance(item, bytes):
            return self.format_binary_data(item)
        if isinstance(item, Mapping) and "encoded" in item:
            return str(item["encoded"])
        return str(item)

    def _text_items(self, value):
        if isinstance(value, (list, tuple, set)):
            flattened = []
            for item in value:
                flattened.extend(item if isinstance(item, (list, tuple)) else [item])
            return [self._format_item(item) for item in flattened]
        return [self._format_item(value)]

    def _wrap(self, text):
        length = self.config['wrap_length']
        if getattr(self.args, "nowrap", False) or len(text) <= length:
            return [text]
        return [text[index:index + length] for index in range(0, len(text), length)]

    def _items(self, value, inline=False):
        items = self._text_items(value)
        if inline and isinstance(value, (list, tuple)):
            return [", ".join(items)] if items else []
        return items

    def _lines(self, value, inline=False):
        items = self._items(value, inline)
        if inline and isinstance(value, (list, tuple)):
            return items
        return [line for item in items for line in self._wrap(item)]

    def _visible(self, lines):
        return self.config['show_empty_values'] or any(line.strip() for line in lines)

    def _wrap_width(self, prefix_len):
        if getattr(self.args, "nowrap", False):
            return None
        if self._explicit_wrap_length:
            return self.config['wrap_length']
        return max(24, terminal_columns(fallback=100) - prefix_len)

    @classmethod
    def _infer_object_type(cls, record):
        found, raw_classes = cls._lookup(record, 'objectClass')
        if not found or not raw_classes:
            return None, Theme.MUTED
        if isinstance(raw_classes, (list, tuple, set)):
            classes = [str(c) for c in raw_classes if c]
        else:
            classes = [str(raw_classes)]
        if not classes:
            return None, Theme.MUTED

        lower_set = {c.casefold() for c in classes}
        if 'msds-delegatedmanagedserviceaccount' in lower_set:
            return 'dmsa', Theme.TYPE_USER
        if 'msds-groupmanagedserviceaccount' in lower_set:
            return 'gmsa', Theme.TYPE_USER
        if 'msds-managedserviceaccount' in lower_set:
            return 'msa', Theme.TYPE_USER
        if 'computer' in lower_set:
            _, uac = cls._lookup(record, 'userAccountControl')
            uac_str = ", ".join(str(x) for x in uac) if isinstance(uac, (list, tuple)) else str(uac or "")
            if 'SERVER_TRUST_ACCOUNT' in uac_str:
                return 'dc', Theme.TYPE_COMPUTER
            return 'computer', Theme.TYPE_COMPUTER
        if 'group' in lower_set:
            return 'group', Theme.TYPE_GROUP
        if 'user' in lower_set or 'inetorgperson' in lower_set:
            return 'user', Theme.TYPE_USER
        if 'contact' in lower_set:
            return 'contact', Theme.TYPE_USER
        if 'organizationalunit' in lower_set:
            return 'ou', Theme.TYPE_OU
        if 'domaindns' in lower_set or 'domain' in lower_set:
            return 'domain', Theme.TYPE_DOMAIN
        if 'trusteddomain' in lower_set:
            return 'trust', Theme.TYPE_DOMAIN
        if 'grouppolicycontainer' in lower_set:
            return 'gpo', Theme.TYPE_OU
        if 'pkicertificatetemplate' in lower_set:
            return 'template', Theme.TYPE_OTHER
        if 'pkienrollmentservice' in lower_set:
            return 'ca', Theme.TYPE_OTHER
        if 'dnszone' in lower_set or 'dnsnode' in lower_set:
            return 'dns', Theme.TYPE_OTHER
        if 'container' in lower_set or 'builtindomain' in lower_set:
            return 'container', Theme.TYPE_CONTAINER
        return classes[-1], Theme.TYPE_OTHER

    @classmethod
    def _extract_title(cls, record, visible_keys, inline=False):
        visible_cf = {str(k).casefold() for k in visible_keys}
        if inline:
            for candidate in ('SecurityIdentifier', 'IdentityReference', 'ObjectDN'):
                if candidate.casefold() not in visible_cf:
                    continue
                found, val = cls._lookup(record, candidate)
                if found and val:
                    text = val[0] if isinstance(val, (list, tuple)) else val
                    cleaned = strip_ansi(str(text)).strip()
                    if cleaned:
                        return cleaned
            return None

        for candidate in _TITLE_KEYS:
            if candidate.casefold() not in visible_cf:
                continue
            found, val = cls._lookup(record, candidate)
            if not found or val is None:
                continue
            if isinstance(val, (list, tuple)):
                if not val:
                    continue
                text = val[0]
            else:
                text = val
            if isinstance(text, (bytes, bytearray, Mapping)):
                continue
            cleaned = strip_ansi(str(text)).strip()
            if not cleaned:
                continue
            if ("," in cleaned and is_dn(cleaned)) or candidate.casefold() in ('distinguishedname', 'targetdn', 'objectdn'):
                try:
                    parts = parse_dn(cleaned)
                    if parts:
                        return parts[0][1].replace('\\,', ',')
                except LDAPInvalidDnError:
                    pass
            return cleaned
        return None

    def _format_record_header(self, record, visible_keys, inline=False):
        title = self._extract_title(record, visible_keys, inline=inline)
        if not title:
            return None

        badge_text = None
        badge_color = Theme.MUTED
        dot_color = Theme.MUTED

        if inline:
            _, ace_type = self._lookup(record, 'ACEType')
            ace_str = str(ace_type or '').upper()
            if 'DENIED' in ace_str:
                badge_text = 'DENY'
                badge_color = Theme.DANGER
                dot_color = Theme.DANGER
            elif 'ALLOWED' in ace_str:
                badge_text = 'ALLOW'
                badge_color = Theme.SUCCESS
                dot_color = Theme.SUCCESS
            else:
                badge_text = 'ACE'
        else:
            badge_text, dot_color = self._infer_object_type(record)

        rule_width = min(terminal_columns(fallback=100), 100)
        dot = style("●", dot_color)
        styled_title = style(title, Theme.BOLD)
        if badge_text:
            styled_badge = style(badge_text, badge_color)
            prefix = f"{dot} {styled_title}  {styled_badge}"
            visible_len = 2 + len(title) + 2 + len(badge_text)
        else:
            prefix = f"{dot} {styled_title}"
            visible_len = 2 + len(title)

        remaining = rule_width - visible_len - 1
        if remaining >= 3:
            return f"{prefix} {style('─' * remaining, Theme.HAIRLINE)}"
        return prefix

    @staticmethod
    def _style_token_list(text, token_classifier):
        parts = text.split(", ")
        styled_parts = []
        changed = False
        for part in parts:
            color = token_classifier(part.strip())
            if color:
                styled_parts.append(style(part, color))
                changed = True
            else:
                styled_parts.append(part)
        return ", ".join(styled_parts) if changed else text

    @classmethod
    def _style_value(cls, key, text):
        if not text or '\x1b[' in text:
            return text

        if text.startswith("... (truncated,"):
            return style(text, Theme.MUTED, Theme.ITALIC)

        if "," in text and is_dn(text):
            return style(text, Theme.ACCENT)

        if text.endswith(")") and len(text) <= 128:
            rel_match = _RELATIVE_TIME_RE.match(text)
            if rel_match:
                return f"{rel_match.group(1)} {style(rel_match.group(2), Theme.MUTED)}"

        key_cf = str(key).casefold()

        if text == "Never" and any(
            hint in key_cf for hint in ('logon', 'pwd', 'password', 'expires', 'time', 'date', 'last', 'created', 'changed')
        ):
            return style(text, Theme.MUTED)

        if key_cf == 'acetype':
            upper = text.upper()
            if 'DENIED' in upper:
                return style(text, Theme.DANGER)
            if 'ALLOWED' in upper:
                return style(text, Theme.SUCCESS)
            return text

        if key_cf in _FLAG_KEYS:
            def classify_flag(tok):
                if tok in _DANGER_FLAGS:
                    return Theme.DANGER
                if tok in _WARNING_FLAGS:
                    return Theme.WARNING
                if tok in _GOOD_FLAGS:
                    return Theme.SUCCESS
                return None
            return cls._style_token_list(text, classify_flag)

        if key_cf in _RIGHTS_KEYS:
            def classify_right(tok):
                low = tok.casefold()
                if low in _DANGER_RIGHTS:
                    return Theme.DANGER
                if low in _WARNING_RIGHTS:
                    return Theme.WARNING
                return None
            return cls._style_token_list(text, classify_right)

        if key_cf == 'admincount' and text.strip() == '1':
            return style(text, Theme.BOLD, Theme.WARNING)

        if key_cf == 'vulnerabilities':
            return style(text, Theme.DANGER)

        if key_cf == 'parseerror' and text.strip().casefold() == 'true':
            return style(text, Theme.DANGER)

        if key_cf in _STATUS_KEYS:
            low = text.strip().casefold()
            if low in _STATUS_SUCCESS:
                return style(text, Theme.SUCCESS)
            if low in _STATUS_DANGER:
                return style(text, Theme.DANGER)
            if low in _STATUS_MUTED:
                return style(text, Theme.MUTED)

        return text

    def _print_record_styled(self, record, plain_width, styled_width, keys, inline=False):
        visible_rows = []
        for key in keys:
            item_list = self._items(record[key], inline)
            if not self._visible(item_list):
                continue
            visible_rows.append((key, item_list))

        if not visible_rows:
            return False

        visible_keys = [key for key, _ in visible_rows]
        header = self._format_record_header(record, visible_keys, inline=inline)
        indent = "  " if header else ""
        if header:
            self._emit(header, file_line=False)

        prefix_len = len(indent) + styled_width + 2
        wrap_limit = self._wrap_width(prefix_len)
        colon = style(":", Theme.HAIRLINE)
        guide = style("│", Theme.HAIRLINE)
        item_prefix = f"{indent}{' ' * styled_width}{guide} "
        wrap_prefix = f"{indent}{' ' * (styled_width + 2)}"

        for key, item_list in visible_rows:
            key_label = style(str(key).ljust(styled_width), Theme.KEY)
            first_prefix = f"{indent}{key_label}{colon} "

            screen_lines = []
            for item_idx, item in enumerate(item_list):
                colored_item = self._style_value(key, item)
                if wrap_limit is None:
                    normalized_item = colored_item.replace('\r\n', '\n').replace('\r', '\n')
                    wrapped_item = normalized_item.splitlines() or [normalized_item]
                else:
                    wrapped_item = _wrap_ansi(colored_item, wrap_limit)
                for line_idx, line in enumerate(wrapped_item):
                    if item_idx == 0 and line_idx == 0:
                        screen_lines.append(f"{first_prefix}{line}")
                    elif line_idx == 0:
                        screen_lines.append(f"{item_prefix}{line}")
                    else:
                        screen_lines.append(f"{wrap_prefix}{line}")

            screen_block = "\n".join(screen_lines)
            file_block = None
            if getattr(self.args, "outfile", None):
                plain_lines = self._lines(record[key], inline)
                file_block = f"{str(key).ljust(plain_width)}: " + f"\n{''.ljust(plain_width + 2)}".join(plain_lines)
            self._emit(screen_block, file_line=file_block)

        return True

    def _print_record(self, record, width, keys, inline=False, styled_width=None):
        if self._styled:
            return self._print_record_styled(
                record,
                plain_width=width,
                styled_width=styled_width if styled_width is not None else width,
                keys=keys,
                inline=inline,
            )
        printed = False
        for key in keys:
            lines = self._lines(record[key], inline)
            if not self._visible(lines):
                continue
            self._emit(f"{str(key).ljust(width)}: " + f"\n{''.ljust(width + 2)}".join(lines))
            printed = True
        return printed

    def _print_entries(self, entries, names=None):
        wanted = {str(name).casefold() for name in names} if names else None
        styled_padding = min(self.config['padding'], 2)
        for entry in entries:
            entry = self._normalize_entry(entry)
            if isinstance(entry, str):
                self._emit(entry)
                continue
            records = self._records(entry)
            inline = self._is_acl(entry)
            all_keys = names or [key for record in records for key in record.keys()]
            width = self._width(all_keys)
            styled_width = max((len(str(key)) for key in all_keys), default=0) + styled_padding
            for record in records:
                keys = [key for key in record.keys() if not wanted or str(key).casefold() in wanted]
                if wanted and len(names) == 1:
                    for key in keys:
                        for line in self._lines(record[key], inline):
                            if self._visible([line]):
                                self._emit(line)
                elif self._print_record(record, width, keys, inline, styled_width=styled_width):
                    self._emit()

    def print(self, entries):
        if getattr(self.args, 'paginate', False) and len(entries) > self.config['max_entries']:
            self._print_paginated(entries)
            return
        self._warn_if_cached(entries)
        self._print_entries(entries)

    def print_index(self, entries):
        self._print_entries(self.slice_entries(entries, self.args.select))

    def print_select(self, entries):
        self._print_entries(entries, self.normalize_select(self.args.select))

    def _print_paginated(self, entries):
        self._warn_if_cached(entries)
        page_size = self.config['max_entries']
        total_pages = (len(entries) + page_size - 1) // page_size
        current_page = 1
        while True:
            start = (current_page - 1) * page_size
            end = min(start + page_size, len(entries))
            print(f"\n--- Page {current_page}/{total_pages} (Entries {start + 1}-{end} of {len(entries)}) ---\n")
            self._print_entries(entries[start:end])
            if total_pages <= 1:
                break
            action = input("\nEnter 'n' for next page, 'p' for previous page, 'q' to quit pagination: ").lower()
            if action == 'n' and current_page < total_pages:
                current_page += 1
            elif action == 'p' and current_page > 1:
                current_page -= 1
            elif action == 'q':
                break
            else:
                print("Invalid command or page limit reached.")

    def _cell(self, record, head, inline=False):
        found, value = self._lookup(record, head)
        if not found:
            return ""
        if inline and isinstance(value, (list, tuple)):
            return ", ".join(self._text_items(value))
        return self.format_value_by_type(value)

    def table_view(self, entries):
        self._warn_if_cached(entries)
        select = self.normalize_select(getattr(self.args, "select", None))
        if isinstance(select, int):
            entries = self.slice_entries(entries, select)
        if not entries:
            if self.resolve_table_format() == "json":
                # Route through print_table so -OutFile still receives the
                # single [] document instead of an empty file.
                self.print_table([], [])
            else:
                logging.info("No results found")
            return

        normalized = [self._normalize_entry(entry) for entry in entries]
        records = [(record, self._is_acl(entry)) for entry in normalized for record in self._records(entry)]
        properties = getattr(self.args, "properties", None)
        if isinstance(select, list):
            headers = select
        elif properties and properties != ldap3.ALL_ATTRIBUTES and properties != [ldap3.ALL_ATTRIBUTES]:
            headers = properties
        else:
            headers = list(dict.fromkeys(key for record, _ in records for key in record.keys()))
        rows = [[self._cell(record, head, inline) for head in headers] for record, inline in records]
        self.print_table(entries=rows, headers=headers)

    def _sort_key(self, record, name):
        found, value = self._lookup(record, name)
        items = list(value) if isinstance(value, (list, tuple)) else [value]
        first = items[0] if found and items else None
        if first is None or first == "":
            return (1, 0, "")
        if isinstance(first, (int, float)) and not isinstance(first, bool):
            return (0, first, "")
        if isinstance(first, datetime.datetime):
            return (0, 0, first.isoformat())
        return (0, 0, self._format_item(first).casefold())

    def sort_entries(self, entries, sort_option):
        normalized = [self._normalize_entry(entry) for entry in entries]
        if not any(self._lookup(record, sort_option)[0] for entry in normalized for record in self._records(entry)):
            logging.warning(f"[Formatter] Sort key {sort_option} not found. Skipping...")
            return entries
        if any(isinstance(entry, dict) and isinstance(entry.get("attributes"), list) for entry in normalized):
            sorted_entries = []
            for entry in normalized:
                copied = dict(entry)
                copied["attributes"] = sorted(self._records(entry), key=lambda ace: self._sort_key(ace, sort_option))
                sorted_entries.append(copied)
            return sorted_entries
        order = sorted(range(len(entries)), key=lambda index: self._sort_key((self._records(normalized[index]) or [{}])[0], sort_option))
        return [entries[index] for index in order]

    def _where_test(self, operator, right):
        operator = operator.strip().strip("'\"").strip().lower()
        right = right.casefold()
        if operator in ("not", "!="):
            if right == "null":
                return lambda items: any(item.strip() for item in items)
            return lambda items: right not in items
        if operator == "=" or operator in "equal":
            return lambda items: right in items
        if operator in "contains" or operator in "match":
            return lambda items: any(right in item for item in items)
        return None

    def _where_matches(self, record, name, test):
        found, value = self._lookup(record, name)
        return found and test([item.casefold() for item in self._text_items(value)])

    def alter_entries(self, entries, cond):
        match = self.WHERE_PATTERN.search(cond)
        if not match:
            logging.error('Where argument format error. (e.g. "samaccountname contains admin")')
            return
        left = cond[:match.start()]
        right = cond[match.end():]
        operator = match.group(0)
        left = left.strip("'").strip('"').strip()
        right = right.strip("'").strip('"').strip()
        test = self._where_test(operator, right)
        if not test:
            logging.error('Invalid operator')
            return []

        filtered = []
        for entry in entries:
            normalized = self._normalize_entry(entry)
            if isinstance(normalized, dict) and isinstance(normalized.get("attributes"), list):
                copied = dict(normalized)
                copied["attributes"] = [ace for ace in self._records(normalized) if self._where_matches(ace, left, test)]
                filtered.append(copied)
            elif any(self._where_matches(record, left, test) for record in self._records(normalized)):
                filtered.append(entry)
        return filtered

    def format_value_by_type(self, value):
        """Format a value for a table cell; lists become one item per line."""
        if isinstance(value, list):
            return self.format_list_value(value)
        return self._format_item(value)

    def format_binary_data(self, data):
        """Format binary data according to configuration."""
        if self.config['binary_format'] == 'hex':
            return data.hex()
        return base64.b64encode(data).decode('utf-8')

    def format_list_value(self, value_list):
        """Format a list of values consistently."""
        if not value_list:
            return ""
        shown = value_list[:self.config['max_list_items']]
        result = "\n".join(self._text_items(shown))
        if len(value_list) > len(shown):
            result += f"\n... (truncated, {len(shown)} of {len(value_list)} items shown)"
        return result

    @staticmethod
    def format_pool_stats(stats):
        """Format connection pool statistics in a readable format."""
        print(f"\n{bcolors.BOLD}{bcolors.OKBLUE}Connection Pool Statistics{bcolors.ENDC}")
        print("=" * 50)
        
        # Check if we have the new enhanced format or old format
        if 'summary' in stats and 'pools' in stats:
            # New enhanced format with LDAP and SMB pools
            summary = stats['summary']
            pools = stats['pools']
            
            # Overall statistics
            print(f"{bcolors.BOLD}Pool Overview:{bcolors.ENDC}")
            print(f"  Total Connections: {bcolors.OKGREEN}{summary['total_connections']}{bcolors.ENDC}")
            print(f"  Maximum Allowed:   {bcolors.WARNING}{summary['total_max_connections']}{bcolors.ENDC}")
            print(f"  Failed Attempts:   {bcolors.FAIL if summary['total_failed_attempts'] > 0 else bcolors.OKGREEN}{summary['total_failed_attempts']}{bcolors.ENDC}")
            
            if summary['total_max_connections'] > 0:
                utilization = (summary['total_connections'] / summary['total_max_connections']) * 100
                utilization_color = bcolors.OKGREEN if utilization < 70 else bcolors.WARNING if utilization < 90 else bcolors.FAIL
                print(f"  Pool Utilization:  {utilization_color}{utilization:.1f}%{bcolors.ENDC}")
            
            print(f"  LDAP Domains:      {bcolors.OKCYAN}{summary['ldap_domains']}{bcolors.ENDC}")
            print(f"  SMB Hosts:         {bcolors.OKCYAN}{summary['smb_hosts']}{bcolors.ENDC}")
            
            # LDAP Pool Details
            if 'ldap' in pools and pools['ldap'].get('total_connections', 0) > 0:
                ldap_pool = pools['ldap']
                print(f"\n{bcolors.BOLD}{bcolors.OKBLUE}LDAP Connection Pool:{bcolors.ENDC}")
                print("-" * 50)
                print(f"  Connections: {bcolors.OKGREEN}{ldap_pool['total_connections']}{bcolors.ENDC}/{bcolors.WARNING}{ldap_pool['max_connections']}{bcolors.ENDC}")
                print(f"  Utilization: {bcolors.OKGREEN}{summary['pool_utilization']['ldap']:.1f}%{bcolors.ENDC}")
                print(f"  Failed Attempts: {bcolors.FAIL if ldap_pool['failed_attempts'] > 0 else bcolors.OKGREEN}{ldap_pool['failed_attempts']}{bcolors.ENDC}")
                
                # Domain-specific statistics
                if ldap_pool.get('domains'):
                    print(f"\n  {bcolors.BOLD}Domain Connections:{bcolors.ENDC}")
                    for domain, domain_stats in ldap_pool['domains'].items():
                        FORMATTER._format_connection_details(domain, domain_stats, "Domain")
            
            # SMB Pool Details
            if 'smb' in pools and pools['smb'].get('total_connections', 0) > 0:
                smb_pool = pools['smb']
                print(f"\n{bcolors.BOLD}{bcolors.OKBLUE}SMB Connection Pool:{bcolors.ENDC}")
                print("-" * 50)
                print(f"  Connections: {bcolors.OKGREEN}{smb_pool['total_connections']}{bcolors.ENDC}/{bcolors.WARNING}{smb_pool['max_connections']}{bcolors.ENDC}")
                print(f"  Utilization: {bcolors.OKGREEN}{summary['pool_utilization']['smb']:.1f}%{bcolors.ENDC}")
                print(f"  Failed Attempts: {bcolors.FAIL if smb_pool['failed_attempts'] > 0 else bcolors.OKGREEN}{smb_pool['failed_attempts']}{bcolors.ENDC}")
                
                # Host-specific statistics
                if smb_pool.get('hosts'):
                    print(f"\n  {bcolors.BOLD}Host Connections:{bcolors.ENDC}")
                    for host, host_stats in smb_pool['hosts'].items():
                        FORMATTER._format_connection_details(host, host_stats, "Host")
            
            # Pool Health Summary
            print(f"\n{bcolors.BOLD}Pool Health Summary:{bcolors.ENDC}")
            print("-" * 50)
            
            # LDAP health
            if 'ldap' in pools and pools['ldap'].get('domains'):
                ldap_healthy = sum(1 for d in pools['ldap']['domains'].values() if d.get('is_alive', False))
                ldap_total = len(pools['ldap']['domains'])
                ldap_health = (ldap_healthy / ldap_total * 100) if ldap_total > 0 else 0
                health_color = bcolors.OKGREEN if ldap_health == 100 else bcolors.WARNING if ldap_health >= 50 else bcolors.FAIL
                print(f"  LDAP Health: {health_color}{ldap_health:.1f}%{bcolors.ENDC} ({ldap_healthy}/{ldap_total} domains)")
            
            # SMB health
            if 'smb' in pools and pools['smb'].get('hosts'):
                smb_healthy = sum(1 for h in pools['smb']['hosts'].values() if h.get('is_alive', False))
                smb_total = len(pools['smb']['hosts'])
                smb_health = (smb_healthy / smb_total * 100) if smb_total > 0 else 0
                health_color = bcolors.OKGREEN if smb_health == 100 else bcolors.WARNING if smb_health >= 50 else bcolors.FAIL
                print(f"  SMB Health:  {health_color}{smb_health:.1f}%{bcolors.ENDC} ({smb_healthy}/{smb_total} hosts)")
                
        else:
            # Legacy format compatibility
            print(f"{bcolors.BOLD}Pool Overview:{bcolors.ENDC}")
            print(f"  Total Connections: {bcolors.OKGREEN}{stats.get('total_connections', 0)}{bcolors.ENDC}")
            print(f"  Maximum Allowed:   {bcolors.WARNING}{stats.get('max_connections', 0)}{bcolors.ENDC}")
            print(f"  Failed Attempts:   {bcolors.FAIL if stats.get('failed_attempts', 0) > 0 else bcolors.OKGREEN}{stats.get('failed_attempts', 0)}{bcolors.ENDC}")
            
            if stats.get('max_connections', 0) > 0:
                utilization = (stats.get('total_connections', 0) / stats['max_connections']) * 100
                utilization_color = bcolors.OKGREEN if utilization < 70 else bcolors.WARNING if utilization < 90 else bcolors.FAIL
                print(f"  Pool Utilization:  {utilization_color}{utilization:.1f}%{bcolors.ENDC}")
            
            # Domain-specific statistics for legacy format
            if stats.get('domains'):
                print(f"\n{bcolors.BOLD}Domain Connections:{bcolors.ENDC}")
                print("-" * 50)
                for domain, domain_stats in stats['domains'].items():
                    FORMATTER._format_connection_details(domain, domain_stats, "Domain")
        
        print("\n" + "=" * 50)
        print()

    @staticmethod
    def _format_connection_details(name, stats, connection_type):
        """Format individual connection details (domain or host)."""
        import time
        
        # Format timestamps
        last_used_time = datetime.datetime.fromtimestamp(stats['last_used'])
        last_used_str = last_used_time.strftime('%Y-%m-%d %H:%M:%S')
        
        # Calculate time since last use
        time_since_use = time.time() - stats['last_used']
        if time_since_use < 60:
            time_since_str = f"{time_since_use:.1f} seconds ago"
        elif time_since_use < 3600:
            time_since_str = f"{time_since_use/60:.1f} minutes ago"
        else:
            time_since_str = f"{time_since_use/3600:.1f} hours ago"
        
        # Format connection age
        age_seconds = stats['age']
        if age_seconds < 60:
            age_str = f"{age_seconds:.1f} seconds"
        elif age_seconds < 3600:
            age_str = f"{age_seconds/60:.1f} minutes"
        else:
            age_str = f"{age_seconds/3600:.1f} hours"
        
        # Connection status color
        status_color = bcolors.OKGREEN if stats['is_alive'] else bcolors.FAIL
        status_text = "ALIVE" if stats['is_alive'] else "DEAD"
        
        print(f"\n    {bcolors.BOLD}{bcolors.OKCYAN}{connection_type}:{bcolors.ENDC} {name.upper()}")
        print(f"      Status:     {status_color}{status_text}{bcolors.ENDC}")
        print(f"      Use Count:  {stats['use_count']}")
        print(f"      Age:        {age_str}")
        print(f"      Last Used:  {last_used_str} ({time_since_str})")
