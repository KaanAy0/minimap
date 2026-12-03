import os
import sys

STYLES = {
    "red": "91", "green": "92", "yellow": "93", "blue": "94", "magenta": "95",
    "cyan": "96", "white": "97", "gray": "90", "bold": "1",
}

_color = False
_quiet = False
_bar_open = False


def setup(color=True, quiet=False):
    global _color, _quiet
    _quiet = quiet
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    _color = bool(color and sys.stdout.isatty() and "NO_COLOR" not in os.environ)
    if _color and os.name == "nt":
        os.system("")


def paint(text, *styles):
    text = str(text)
    if not _color or not styles:
        return text
    return "\033[" + ";".join(STYLES[s] for s in styles) + "m" + text + "\033[0m"


def out(text=""):
    print(text)


def end_bar():
    global _bar_open
    if _bar_open:
        sys.stderr.write("\n")
        sys.stderr.flush()
        _bar_open = False


def _emit(tag, style, msg, always):
    if _quiet and not always:
        return
    end_bar()
    print(paint(tag, style) + " " + str(msg), file=sys.stderr)


def info(msg):
    _emit("[*]", "cyan", msg, False)


def ok(msg):
    _emit("[+]", "green", msg, False)


def warn(msg):
    _emit("[!]", "yellow", msg, True)


def fail(msg):
    _emit("[-]", "red", msg, True)


def progress(done, total, label=""):
    global _bar_open
    if _quiet or not sys.stderr.isatty():
        return
    width = 28
    ratio = done / total if total else 1
    filled = int(width * ratio)
    bar = paint("█" * filled, "green") + paint("░" * (width - filled), "gray")
    sys.stderr.write(f"\r  {bar} {ratio * 100:5.1f}%  {done}/{total} {label}   ")
    sys.stderr.flush()
    _bar_open = True


def ask(prompt, default=None):
    end_bar()
    hint = paint(f" [{default}]", "gray") if default not in (None, "") else ""
    value = input(f"{paint('?', 'cyan')} {prompt}{hint}: ").strip()
    if value:
        return value
    return "" if default is None else str(default)


def confirm(prompt, default=False):
    answer = ask(prompt + " (e/h)", "e" if default else "h")
    return answer.lower().startswith("e")


def row(cells, widths, indent=2):
    parts = []
    for cell, width in zip(cells, widths):
        text, styles = cell if isinstance(cell, tuple) else (cell, ())
        text = str(text)
        parts.append(paint(text, *styles) + " " * max(0, width - len(text)))
    return " " * indent + "".join(parts).rstrip()
