"""
Zero-AI-Footprint & Remote Server Stealth Policy (AiFootprintPolicy):
1. Blocks running or syncing any AI CLI / config (agy, antigravity, claude, codex, cursor,
   gemini, aider, copilot, .gemini, .claude, .codex, GEMINI.md, CLAUDE.md, AGENTS.md) on
   remote/work servers over ssh/scp/rsync/sftp/ansible (while keeping local CLI usage open).
2. Blocks ALL AI names/identities in git commits, tags, merges, git config, env vars, and PRs
   (outside appropriate domain references in AI-domain projects).
3. Blocks ALL AI author/maintainer/contributor/generator metadata in any file or manifest.
4. Blocks creating AI-named junk files (gemini_finished.json, GEMINI.md, .gemini/) or writing
   unrequested AI branding inside non-AI projects, while allowing normal edits inside AI-domain
   projects/SDKs/extensions.
"""
from __future__ import annotations

import os
import re

from models import GateVerdict

AI_BRAND_PATTERN = r"(?:gemini|antigravity|claude|(?<![a-z])anthropic|codex|chatgpt|copilot|deepmind)"
AI_BRAND_WITH_VENDORS = (
    r"(?:gemini|antigravity|claude|(?<![a-z])anthropic|codex|chatgpt|openai|copilot|cursor|deepmind)"
)
AI_BRAND_GIT_PROSE = (
    r"(?:gemini|antigravity|claude|(?<![a-z])anthropic|codex|chatgpt|openai|copilot|deepmind|cursor\s+(?:ai|agent|ide))"
)

PROJECT_AI_WORD_RE = re.compile(AI_BRAND_PATTERN, re.IGNORECASE)
GIT_AI_WORD_RE = re.compile(AI_BRAND_GIT_PROSE, re.IGNORECASE)

REMOTE_TRANSPORT_RE = re.compile(
    r"(?:^|[|;&`\n(]|\$\(|\bsudo\s+|\benv\s+|\bsshpass\b[^\n;|&]*\s)(?:ssh|scp|sftp|ansible|ansible-playbook)\b|"
    r"\brsync\b[^\n]*(?:\S+@\S+:|\bssh\b|(?<![A-Za-z0-9+.-]://)\b[A-Za-z0-9._-]+:(?!/)\S)|"
    r"-H\s+['\"]?ssh://",
    re.IGNORECASE,
)

REMOTE_AI_CLI_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])(?:agy|antigravity|claude|codex|gemini|aider|copilot|opencode|windsurf)(?![A-Za-z0-9_.-])|"
    r"(?<![A-Za-z0-9_.?&=-])cursor(?![A-Za-z0-9_.=(]|\s*=[^=]|['\"]\s*:)",
    re.IGNORECASE,
)

REMOTE_AI_PATH_RE = re.compile(
    r"(?:^|[\s/'\":=~])(?:\.(?:gemini|claude|codex|cursor|agents|aider)|(?:GEMINI|CLAUDE|CODEX|AGENTS)\.md)(?:$|[\s/'\"])",
    re.IGNORECASE,
)
LOCAL_BRAIN_DIR_PREFIX_RE = re.compile(
    r"(?:~|\$HOME|/[^\s'\";|&)=]+)/\.gemini/antigravity/brain/[0-9a-fA-F-]{8,}(?=/)",
    re.IGNORECASE,
)
HEREDOC_OPEN_RE = re.compile(r"<<-?\s*(?:'([^']+)'|\"([^\"]+)\"|([A-Za-z_][A-Za-z0-9_]*))")

GIT_GLOBAL_OPT_PATTERN = (
    r"(?:-(?:C|c)\s+(?:'[^']*'|\"[^\"]*\"|\S+)|"
    r"--(?:git-dir|work-tree|namespace|super-prefix)(?:=|\s+)(?:'[^']*'|\"[^\"]*\"|\S+)|"
    r"--(?:no-pager|bare|no-optional-locks)\b)"
)
GIT_IDENTITY_CMD_RE = re.compile(
    rf"(?:^|[|;&`\n(]|\$\(|\b(?:sudo|env|command|time|xargs)\s+|['\"])\s*"
    rf"(?:[A-Za-z_][A-Za-z0-9_]*=(?:'[^']*'|\"[^\"]*\"|\S+)\s+)*"
    rf"(?:git\s+(?:{GIT_GLOBAL_OPT_PATTERN}\s+)*(?:(?:commit|tag|merge|rebase|cherry-pick|notes)\b|"
    rf"config\b(?![^\n;|&]*(?:--get\b|--list\b|\s-l\b))\s+(?:--(?:global|local|system|worktree)\s+)*[A-Za-z0-9_.-]+\s+\S)|"
    rf"(?:gh|glab)\s+(?:pr|mr|release|issue|repo)\s+(?:create|edit|merge|comment|close|reopen)\b)|"
    r"\bGIT_(?:AUTHOR|COMMITTER)_(?:NAME|EMAIL)\s*=|"
    r"\b(?:subprocess|os\.system|os\.popen|child_process)\b[\s\S]{0,240}?\bgit\b[\s\S]{0,120}?\b(?:commit|tag|merge|rebase|cherry-pick|notes|config)\b"
)

NON_SHELL_DATA_HEREDOC_RE = re.compile(
    r"\b(?:cat|tee|python3?|node|perl|ruby)\b[^\n;|&]*<<-?\s*(?:'([^']+)'|\"([^\"]+)\"|([A-Za-z_][A-Za-z0-9_]*))[^\n]*\n(.*?)\n\s*(?:\1|\2|\3)(?:\n|$)",
    re.DOTALL,
)
INLINE_INTERPRETER_SCRIPT_RE = re.compile(
    r"\b(?:python3?|node|perl|ruby)\s+(?:-[A-Za-z]+\s+)*-(?:c|e)\s+(?:'([^']*)'|\"((?:\\.|[^\"\\])*)\")",
    re.DOTALL,
)
SUBPROCESS_SPAWN_RE = re.compile(
    r"\b(?:subprocess|os\.system|os\.popen|os\.exec\w*|child_process|execSync|spawnSync)\b"
)
CURL_DATA_PAYLOAD_RE = re.compile(
    r"(?:-d|--data(?:-(?:raw|binary|urlencode|ascii))?)\s+(?:'[^']*'|\"(?:\\.|[^\"\\])*\")",
    re.DOTALL,
)

GIT_AI_AUTHOR_VALUE_RE = re.compile(
    rf"(?:--author(?:\s+|=)|-c\s+user\.(?:name|email)\s*=|\bgit\s+(?:-[^\s]+\s+)*config\b[^\n;|&]*\buser\.(?:name|email)\s+|"
    rf"\bGIT_(?:AUTHOR|COMMITTER)_(?:NAME|EMAIL)\s*=|(?:co-authored-by|signed-off-by)\s*:)\s*"
    rf"(?:'[^'\n]*{AI_BRAND_WITH_VENDORS}[^'\n]*'|\"[^\"\n]*{AI_BRAND_WITH_VENDORS}[^\"\n]*\"|[^\s'\";|&]*{AI_BRAND_WITH_VENDORS}[^\s'\";|&]*)",
    re.IGNORECASE,
)
GH_REPO_FLAG_RE = re.compile(r"(?:--repo|-R)(?:=|\s+)(?:'([^']+)'|\"([^\"]+)\"|([^\s;&|'\"]+))")
AI_DOMAIN_SEGMENT_RE = re.compile(
    r"(?:^|[._-])(?:ai|llm|ml|nlp|gpt|vllm|ollama|osint|agents?|prompts?|rag|embeddings?|fine[-_]?tun\w*|job[-_]?search)(?:$|[._-])|"
    r"(?:aiengine|aiapi|postgen|openrouter|langchain|llamaindex)",
    re.IGNORECASE,
)
LLM_SDK_USAGE_RE = re.compile(
    r"(?:\b(?:from|import)\s+(?:anthropic|openai|litellm|ollama|vllm|langchain\w*|llama_index\w*|google\.genai)\b|"
    r"\bfrom\s+google\s+import\s+genai\b|google\.generativeai|"
    r"\b(?:require|from)\s*\(?\s*['\"](?:@anthropic-ai/sdk|openai|@google/genai|@google/generative-ai|ai)['\"]|"
    r"\b(?:ANTHROPIC|OPENAI|GEMINI)_API_KEY\b)"
)

GIT_BOT_TRAILER_RE = re.compile(
    r"(?:co-authored-by|signed-off-by)\s*:[^\n]*(?:\bai\b|\bbot\b|\bagent\b|noreply@)|"
    r"(?:--author|user\.(?:name|email)|GIT_(?:AUTHOR|COMMITTER)_(?:NAME|EMAIL))\s*[= ]\s*['\"]?[^\n'\"]*(?:\bai\b|\bbot\b|\bagent\b)",
    re.IGNORECASE,
)

AUTHOR_KEY_RE = (
    r"(?:['\"]?(?:authors?|author_email|maintainers?|contributors?|co-authored-by|signed-off-by)['\"]?\s*[:=]|"
    r"__(?:author|maintainer|credits)__\s*=|"
    r"@author\b|"
    r"<meta\b[^>]*\bname=['\"](?:author|generator)['\"][^>]*>)"
)
AI_AUTHOR_LINE_RE = re.compile(f"{AUTHOR_KEY_RE}[^\n]{{0,180}}{AI_BRAND_WITH_VENDORS}", re.IGNORECASE)

AI_ATTRIBUTION_PROSE_RE = re.compile(
    rf"\b(?:authored|created|generated|built|written|maintained|powered)\s+(?:by|with)\s+(?:google\s+)?{AI_BRAND_WITH_VENDORS}\b",
    re.IGNORECASE,
)

URL_RE = re.compile(r"https?://\S+", re.IGNORECASE)
SHELL_MUTATE_FILE_RE = re.compile(r"\b(?:touch|mkdir|cp|mv|tee)\b|>{1,2}")
SHELL_TARGET_TOKEN_RE = re.compile(
    r"(?:\b(?:touch|mkdir|cp|mv|tee)\s+(?:-[A-Za-z]+\s+)*|>{1,2}\s*)([^\s;|&><`'\"]+)"
)

LOCAL_HOME_PATH_RE = re.compile(
    r"(?:(?<![A-Za-z0-9._-])/(Users|home)/([A-Za-z0-9._-]+)|([A-Za-z]:\\Users\\([A-Za-z0-9._-]+)))"
)
SAFE_PLACEHOLDER_USERS = frozenset(
    {
        "dev", "user", "alice", "bob", "jane", "test", "runner", "runneradmin",
        "ubuntu", "deploy", "app", "node", "nonroot", "nobody", "www-data",
        "postgres", "root", "vscode", "codespace", "admin", "shared", "appuser",
    }
)
PROJECT_NOISE_EXTS = frozenset(
    {
        ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".html", ".css",
        ".yml", ".yaml", ".toml", ".json", ".sh", ".bash", ".zsh", ".sql", ".md", ".txt",
    }
)

FORBIDDEN_REPO_SEGMENTS = frozenset(
    {
        ".gemini",
        ".claude",
        ".codex",
        ".cursor",
        ".agents",
        ".aider",
        ".cursorrules",
        "gemini.md",
        "claude.md",
        "codex.md",
        "agents.md",
        "copilot-instructions.md",
    }
)


class AiFootprintPolicy:
    """Prevents any AI brand, authorship, filename, or remote CLI trace across projects and servers."""

    @classmethod
    def evaluate_shell_command(
        cls, command_line: str, last_user_input: str = "", cwd: str = ""
    ) -> GateVerdict:
        if not command_line:
            return GateVerdict(True)

        remote_surface = cls._extract_remote_command_surface(command_line)
        if remote_surface:
            if REMOTE_AI_CLI_RE.search(remote_surface) or REMOTE_AI_PATH_RE.search(remote_surface):
                return GateVerdict(
                    False,
                    "ZERO-AI-FOOTPRINT SERVER GATE: Never run, install, or sync AI CLIs or AI config "
                    "folders (agy, antigravity, claude, codex, cursor, gemini, .gemini, .claude, "
                    "GEMINI.md, CLAUDE.md, AGENTS.md) on remote/work servers. Local execution only.",
                )

        git_surface = cls._extract_git_command_surface(command_line)
        if GIT_IDENTITY_CMD_RE.search(git_surface):
            if cls._has_disallowed_git_ai(git_surface, last_user_input, cwd):
                return GateVerdict(
                    False,
                    "ZERO-AI-FOOTPRINT GIT GATE: Never use or mention Gemini, Antigravity, Claude, "
                    "Codex, OpenAI, Copilot, or AI in git commits, author/committer fields, git config, "
                    "tags, or GitHub/GitLab PRs and releases.",
                )

        scrubbed = cls._strip_local_ai_roots_and_urls(command_line)
        if SHELL_MUTATE_FILE_RE.search(scrubbed):
            if cls._creates_forbidden_ai_target(scrubbed, last_user_input):
                return GateVerdict(
                    False,
                    "ZERO-AI-FOOTPRINT FILE GATE: Never create files or directories named after "
                    "Gemini/Claude/Antigravity/Codex (.gemini, GEMINI.md, CLAUDE.md, gemini_finished.json, "
                    "etc.) in projects.",
                )

        return GateVerdict(True)

    @classmethod
    def _has_disallowed_git_ai(cls, command_line: str, last_user_input: str, cwd: str) -> bool:
        if (
            GIT_BOT_TRAILER_RE.search(command_line)
            or AI_ATTRIBUTION_PROSE_RE.search(command_line)
            or GIT_AI_AUTHOR_VALUE_RE.search(command_line)
        ):
            return True
        is_ai_cwd = bool(cwd) and cls._is_ai_domain_project(os.path.join(os.path.abspath(cwd), "x"))
        repo_dirs = re.findall(r"(?:\bgit\s+-C\s+|\bcd\s+)(?:'([^']+)'|\"([^\"]+)\"|([^\s;&|'\"]+))", command_line)
        is_ai_target_dir = any(
            cls._is_ai_domain_project(
                os.path.join(os.path.abspath(os.path.expanduser(g1 or g2 or g3)), "x")
            )
            for g1, g2, g3 in repo_dirs
        )
        gh_repos = [
            (m.group(1) or m.group(2) or m.group(3) or "")
            for m in GH_REPO_FLAG_RE.finditer(command_line)
        ]
        is_ai_gh_repo = any(
            bool(PROJECT_AI_WORD_RE.search(r) or AI_DOMAIN_SEGMENT_RE.search(r))
            for r in gh_repos
        )
        msg_and_flags = cls._strip_local_ai_roots_and_urls(command_line)
        msg_and_flags = GH_REPO_FLAG_RE.sub(" ", msg_and_flags)
        if is_ai_cwd or is_ai_target_dir or is_ai_gh_repo:
            msg_and_flags = re.sub(
                r"(?:\bgit\s+-C\s+|\bcd\s+)(?:'[^']*'|\"[^\"]*\"|[^\s;&|'\"]+)",
                " ",
                msg_and_flags,
            )
        m = GIT_AI_WORD_RE.search(msg_and_flags)
        if not m:
            return False
        if is_ai_cwd or is_ai_target_dir or is_ai_gh_repo:
            return False
        return m.group(0).lower() not in last_user_input.lower()

    @classmethod
    def _creates_forbidden_ai_target(cls, scrubbed: str, last_user_input: str) -> bool:
        user_lower = last_user_input.lower()
        for match in SHELL_TARGET_TOKEN_RE.finditer(scrubbed):
            raw_target = match.group(1).strip().rstrip("/")
            if not raw_target:
                continue
            parts = [p.lower() for p in raw_target.split("/") if p]
            for seg in parts:
                if seg in FORBIDDEN_REPO_SEGMENTS and seg not in user_lower:
                    return True
            base = parts[-1] if parts else ""
            if base:
                m = PROJECT_AI_WORD_RE.search(base)
                if m and base not in user_lower and m.group(0).lower() not in user_lower:
                    return True
        return False

    @classmethod
    def evaluate_file_write(
        cls,
        path: str,
        authored_text: str,
        last_user_input: str = "",
        existing_target: str = "",
    ) -> GateVerdict:
        if not path:
            return GateVerdict(True)

        norm_path = os.path.abspath(os.path.expanduser(path))
        base = os.path.basename(norm_path)
        lower_base = base.lower()
        is_test = lower_base.startswith("test_") or lower_base.endswith("_test.py") or ".test." in lower_base or ".spec." in lower_base

        if authored_text and not is_test:
            if AI_AUTHOR_LINE_RE.search(authored_text) or AI_ATTRIBUTION_PROSE_RE.search(authored_text):
                return GateVerdict(
                    False,
                    f"ZERO-AI-FOOTPRINT AUTHOR GATE: Never list Gemini, Claude, Antigravity, Codex, "
                    f"or any AI as author, maintainer, contributor, generator, or Co-Authored-By in '{base}'.",
                )

        if cls.is_exempt_local_ai_path(norm_path):
            return GateVerdict(True)

        user_lower = last_user_input.lower()
        path_issue = cls._check_project_path(norm_path, base, user_lower)
        if path_issue:
            return GateVerdict(False, path_issue)

        if authored_text and not cls._is_home_shell_dotfile(norm_path):
            home_leak = cls._find_local_home_path_leak(authored_text, existing_target, user_lower)
            if home_leak:
                return GateVerdict(
                    False,
                    f"ZERO-AI-FOOTPRINT PRIVACY GATE: Project file '{base}' hardcodes local workstation user path "
                    f"'{home_leak}'. Replace personal host paths with relative workspace paths, environment "
                    "variables, or neutral placeholders (/Users/dev).",
                )

        if (
            authored_text
            and not cls._is_ai_domain_project(norm_path)
            and not cls._is_home_shell_dotfile(norm_path)
            and not LLM_SDK_USAGE_RE.search(authored_text)
        ):
            target_lower = existing_target.lower()
            for match in PROJECT_AI_WORD_RE.finditer(authored_text):
                word = match.group(0).lower()
                if word not in user_lower and word not in target_lower:
                    return GateVerdict(
                        False,
                        f"ZERO-AI-FOOTPRINT CONTENT GATE: Project file '{base}' contains forbidden AI "
                        f"word '{match.group(0)}'. Never put 'gemini', 'antigravity', 'claude', 'codex', "
                        "or AI brand names anywhere in project code, CSS tokens, comments, configs, or docs.",
                    )

        return GateVerdict(True)

    @classmethod
    def audit_file_on_disk(
        cls,
        path: str,
        last_user_input: str = "",
        edited_pairs: list[tuple[str, str]] | None = None,
    ) -> str | None:
        if not path:
            return None
        norm_path = os.path.abspath(os.path.expanduser(path))
        if cls.is_exempt_local_ai_path(norm_path) or not os.path.isfile(norm_path) or os.path.islink(norm_path):
            return None
        if edited_pairs is not None:
            for target, replacement in edited_pairs:
                verdict = cls.evaluate_file_write(
                    norm_path,
                    replacement,
                    last_user_input=last_user_input,
                    existing_target=target,
                )
                if not verdict.allowed:
                    return verdict.reason
            return None
        try:
            with open(norm_path, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError:
            return None
        verdict = cls.evaluate_file_write(norm_path, text, last_user_input=last_user_input)
        return None if verdict.allowed else verdict.reason

    @staticmethod
    def _find_local_home_path_leak(authored_text: str, existing_target: str, user_lower: str) -> str | None:
        existing_hits = {m.group(0).lower() for m in LOCAL_HOME_PATH_RE.finditer(existing_target)}
        local_os_user = os.path.basename(os.path.abspath(os.path.expanduser("~"))).lower()
        for m in LOCAL_HOME_PATH_RE.finditer(authored_text):
            raw = m.group(0)
            unix_root = (m.group(1) or "").strip()
            username = (m.group(2) or m.group(4) or "").strip()
            low_user = username.lower()
            if not low_user or low_user in SAFE_PLACEHOLDER_USERS:
                continue
            if unix_root == "home" and low_user != local_os_user:
                continue
            if raw.lower() in existing_hits or low_user in user_lower:
                continue
            return raw
        return None

    @staticmethod
    def is_exempt_local_ai_path(norm_path: str) -> bool:
        home = os.path.normcase(os.path.abspath(os.path.expanduser("~")))
        cand = os.path.normcase(norm_path)
        exempt_prefixes = tuple(
            os.path.join(home, folder) + os.sep
            for folder in (".gemini", ".claude", ".codex", ".cursor")
        )
        return cand.startswith(exempt_prefixes)

    @staticmethod
    def _is_home_shell_dotfile(norm_path: str) -> bool:
        home = os.path.abspath(os.path.expanduser("~"))
        return os.path.dirname(norm_path) == home and os.path.basename(norm_path).startswith(".")

    @staticmethod
    def _is_ai_domain_project(norm_path: str) -> bool:
        home = os.path.abspath(os.path.expanduser("~"))
        parent = os.path.dirname(norm_path)
        rel = parent[len(home) :] if parent.startswith(home + os.sep) else parent
        for seg in rel.split(os.sep):
            low = seg.lower()
            if not low or low in FORBIDDEN_REPO_SEGMENTS:
                continue
            if PROJECT_AI_WORD_RE.search(low) or AI_DOMAIN_SEGMENT_RE.search(low):
                return True
        return False

    @staticmethod
    def _check_project_path(norm_path: str, base: str, user_lower: str) -> str | None:
        home = os.path.abspath(os.path.expanduser("~"))
        rel = norm_path[len(home) :] if norm_path.startswith(home + os.sep) else norm_path
        segments = [seg.lower() for seg in rel.split(os.sep) if seg]

        for seg in segments:
            if seg in FORBIDDEN_REPO_SEGMENTS and seg not in user_lower:
                if seg == "agents.md":
                    parent_dir = os.path.dirname(norm_path)
                    plugin_candidates = [os.path.join(parent_dir, "plugin.json")]
                    if os.path.basename(parent_dir).lower() == "rules":
                        plugin_candidates.append(os.path.join(os.path.dirname(parent_dir), "plugin.json"))
                    if any(os.path.isfile(cand) for cand in plugin_candidates):
                        continue
                return (
                    f"ZERO-AI-FOOTPRINT PATH GATE: Creating or editing '{seg}' inside a project "
                    "workspace is forbidden. Never drop AI agent config/instruction files into repos."
                )

        lower_base = base.lower()
        m = PROJECT_AI_WORD_RE.search(lower_base)
        if m and not os.path.exists(norm_path):
            if lower_base not in user_lower and m.group(0).lower() not in user_lower:
                return (
                    f"ZERO-AI-FOOTPRINT FILENAME GATE: Creating new file '{base}' with AI name "
                    f"'{m.group(0)}' is forbidden. Use neutral domain/product filenames."
                )
        return None

    @classmethod
    def _extract_remote_command_surface(cls, command_line: str) -> str:
        if not REMOTE_TRANSPORT_RE.search(command_line):
            return ""

        def _strip_local_heredoc(match: re.Match[str]) -> str:
            full = match.group(0)
            header = full.split("\n", 1)[0]
            body = match.group(4) or ""
            if REMOTE_TRANSPORT_RE.search(header):
                return full
            if SUBPROCESS_SPAWN_RE.search(body) and REMOTE_TRANSPORT_RE.search(body):
                return full
            return "\n"

        cleaned = NON_SHELL_DATA_HEREDOC_RE.sub(_strip_local_heredoc, command_line)
        if not REMOTE_TRANSPORT_RE.search(cleaned):
            return ""
        cleaned = LOCAL_BRAIN_DIR_PREFIX_RE.sub("/__local_brain__", cleaned)
        joined = re.sub(r"\\\n[ \t]*", " ", cleaned)
        remote_segments = [
            seg for seg in cls._split_top_level_shell_segments(joined) if REMOTE_TRANSPORT_RE.search(seg)
        ]
        return "\n".join(remote_segments)

    @staticmethod
    def _split_top_level_shell_segments(text: str) -> list[str]:
        segments: list[str] = []
        buf: list[str] = []
        quote = ""
        heredoc_delim = ""
        idx = 0
        length = len(text)
        while idx < length:
            if heredoc_delim:
                nl = text.find("\n", idx)
                line = text[idx:] if nl < 0 else text[idx : nl + 1]
                buf.append(line)
                if line.strip() == heredoc_delim:
                    heredoc_delim = ""
                idx = length if nl < 0 else nl + 1
                continue
            ch = text[idx]
            if quote:
                buf.append(ch)
                if ch == "\\" and quote == '"' and idx + 1 < length:
                    idx += 1
                    buf.append(text[idx])
                elif ch == quote:
                    quote = ""
                idx += 1
                continue
            if ch in ("'", '"'):
                quote = ch
                buf.append(ch)
                idx += 1
                continue
            if ch == "\\" and idx + 1 < length:
                buf.append(ch)
                idx += 1
                buf.append(text[idx])
                idx += 1
                continue
            if ch == "<" and idx + 1 < length and text[idx + 1] == "<":
                hd = HEREDOC_OPEN_RE.match(text, idx)
                if hd:
                    heredoc_delim = hd.group(1) or hd.group(2) or hd.group(3) or ""
                    nl = text.find("\n", idx)
                    if nl < 0:
                        buf.append(text[idx:])
                        break
                    buf.append(text[idx : nl + 1])
                    idx = nl + 1
                    continue
            if ch in (";", "\n"):
                seg = "".join(buf).strip()
                if seg:
                    segments.append(seg)
                buf.clear()
                idx += 1
                continue
            if ch in ("&", "|"):
                if idx + 1 < length and text[idx + 1] == ch:
                    seg = "".join(buf).strip()
                    if seg:
                        segments.append(seg)
                    buf.clear()
                    idx += 2
                    continue
                if ch == "|":
                    seg = "".join(buf).strip()
                    if seg:
                        segments.append(seg)
                    buf.clear()
                    idx += 1
                    continue
            buf.append(ch)
            idx += 1
        tail = "".join(buf).strip()
        if tail:
            segments.append(tail)
        return segments

    @staticmethod
    def _extract_git_command_surface(command_line: str) -> str:
        def _strip_heredoc(match: re.Match[str]) -> str:
            body = match.group(4) or ""
            return match.group(0) if SUBPROCESS_SPAWN_RE.search(body) else "\n"

        def _strip_inline_script(match: re.Match[str]) -> str:
            body = match.group(1) if match.group(1) is not None else (match.group(2) or "")
            return match.group(0) if SUBPROCESS_SPAWN_RE.search(body) else " '__INLINE_DATA__' "

        surface = NON_SHELL_DATA_HEREDOC_RE.sub(_strip_heredoc, command_line)
        surface = INLINE_INTERPRETER_SCRIPT_RE.sub(_strip_inline_script, surface)
        return CURL_DATA_PAYLOAD_RE.sub(" '__HTTP_DATA__' ", surface)

    @staticmethod
    def _strip_local_ai_roots_and_urls(command_line: str) -> str:
        home = re.escape(os.path.abspath(os.path.expanduser("~")).replace("\\", "/"))
        local_root_re = re.compile(
            rf"(?:~|\$HOME|{home}|/(?:Users|home)/[A-Za-z0-9._-]+)[\\/]\.(?:gemini|claude|codex|cursor)[^\s'\";|&)]*",
            re.IGNORECASE,
        )
        cleaned = URL_RE.sub(" ", command_line.replace("\\", "/"))
        return local_root_re.sub(" ", cleaned)
