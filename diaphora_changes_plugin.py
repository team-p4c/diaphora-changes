"""IDA plugin: list the loaded Diaphora matches whose code changed.

Ctrl+Shift+B asks for filter options, the same ones as the CLI, and remembers them.
On macOS it is Control+Shift+B, not Command.
"""

from __future__ import annotations

import functools
import gc
import shlex
import sys
import traceback
from pathlib import Path

import ida_diskio
import ida_idaapi
import ida_kernwin

sys.path.insert(0, str(Path(__file__).resolve().parent))
import diaphora_changes as dc  # noqa: E402

SOURCES = (
    ("best", "best_chooser"),
    ("partial", "partial_chooser"),
    ("problematic", "multimatch_chooser"),
    ("unreliable", "unreliable_chooser"),
)
OPTIONS_FILE = Path(ida_diskio.get_user_idadir()) / "diaphora_changes.txt"
ACTION = "diaphora_changes:open"
_shown = None


def find_bindiff():
    # Diaphora sets diaphora_ida.g_bindiff only after a fresh diff. "Load results"
    # keeps its CIDABinDiff in a local variable, so find it on the heap.
    gc.collect()
    found = [
        obj
        for obj in gc.get_objects()
        if type(obj).__name__ == "CIDABinDiff" and getattr(obj, "partial_chooser", None)
    ]
    if not found:
        raise ValueError("No loaded Diaphora result was found. Use Diaphora -> Load results first.")
    size = lambda obj: sum(len(getattr(getattr(obj, a, None), "items", ())) for _, a in SOURCES)  # noqa: E731
    return max(found, key=size)


@functools.lru_cache(maxsize=None)
def chooser_class():
    import diaphora_ida

    class Chooser(diaphora_ida.CIDAChooser):
        """Diaphora's inherited commands read ``self.items``, so it holds the
        original chooser items in the same order as ``self.changes``.
        """

        def __init__(self, bindiff, changes, order, labels):
            self.changes, self.order, self.labels, self.viewers = changes, order, labels, []
            title = f"Changed functions [{labels[0]} -> {labels[1]}] ({len(changes)} shown)"
            diaphora_ida.CDiaphoraChooser.__init__(self, title, bindiff, True)
            columns = [
                ["Line", 7], ["Type", 10], [f"Left address ({labels[0]})", 18], ["Left name", 38],
                [f"Right address ({labels[1]})", 18], ["Right name", 38], ["Ratio", 8],
                ["BB left", 8], ["BB right", 8], ["Delta", 8], ["Delta %", 8],
                ["Description", 35], ["Evidence", 60],
            ]
            diaphora_ida.Choose.__init__(self, title, columns, diaphora_ida.Choose.CH_MULTI)
            self.items = [c.item for c in changes]

        def OnGetLine(self, n):
            c = self.changes[n]
            return [
                f"{n:05d}", c.match_type, c.left_address, c.left_name, c.right_address,
                c.right_name, f"{c.ratio:.3f}", str(c.left_bblocks), str(c.right_bblocks),
                f"{c.delta:+d}", f"{c.delta_pct:.1f}%", c.description,
                c.evidence.summary() if c.evidence else "",
            ]

        def OnDeleteLine(self, _selection):
            return (diaphora_ida.Choose.NOTHING_CHANGED,)

        def get_color(self):
            return diaphora_ida.config.HIGHLIGHT_FUNCTION_PARTIAL

        def show(self, force=False):
            shown = super().show(force)
            # CIDAChooser.show() sorts self.items by ratio. Restore the display order.
            self.items = [c.item for c in self.changes]
            return shown

        def OnCommand(self, n, command):
            if command != self.cmd_diff_c:
                return super().OnCommand(n, command)
            self.pseudo_diff(self.changes[n])
            return True

        def pseudo_diff(self, c):
            pair = self.bindiff.get_sources_diff_data(
                c.item[1], c.item[3], "pseudocode",
                error_func=ida_kernwin.warning, error_label="pseudo-code",
            )
            if pair is None:
                return
            left, right = pair if self.order == "primary-secondary" else pair[::-1]
            lines = lambda side: f"{side['prototype'] or ''}\n{side['pseudocode'] or ''}".split("\n")  # noqa: E731
            formatter = diaphora_ida.HtmlFormatter(
                style=diaphora_ida.get_style(), noclasses=True, linenos=False, nobackground=True
            )
            html = diaphora_ida.CHtmlDiff().make_file(
                lines(left), lines(right), formatter, diaphora_ida.CppLexer()
            )
            viewer = diaphora_ida.CHtmlViewer()
            viewer.Show(html, f"Diff [{' -> '.join(self.labels)}] {left['name']} - {right['name']}")
            self.viewers.append(viewer)

    return Chooser


def database_paths(bindiff):
    return getattr(bindiff, "db_name", None), getattr(bindiff, "last_diff_db", None)


def ask_options():
    line = OPTIONS_FILE.read_text(encoding="utf-8").strip() if OPTIONS_FILE.is_file() else ""
    while True:
        line = ida_kernwin.ask_str(line, ida_kernwin.HIST_CMD, "diaphora-changes options (-h for help)")
        if line is None:
            return None
        try:
            options = dc.parse_options(shlex.split(line), cli=False)
            break
        except SystemExit:
            return None
        except ValueError as exc:
            ida_kernwin.warning(f"Invalid diaphora-changes options:\n{exc}")
    try:
        OPTIONS_FILE.write_text(line + "\n", encoding="utf-8")
    except OSError as exc:
        print(f"[diaphora-changes] could not save the options: {exc}")
    return options


def show_changes():
    global _shown
    options = ask_options()
    if options is None:
        return
    bindiff = find_bindiff()
    paths = database_paths(bindiff)
    order = dc.resolve_order(options.order, *paths)
    exports, files = None, [dc.find_export(str(path or "")) for path in paths]
    try:
        exports = dc.Exports(*files) if None not in files else None
    except ValueError as exc:
        print(f"[diaphora-changes] {exc}")
    if exports is None:
        print("[diaphora-changes] export databases not found, so the Evidence column is empty")
    try:
        items = [(t, item) for t, a in SOURCES for item in getattr(getattr(bindiff, a, None), "items", ())]
        changes = dc.select(items, order, options, exports)
    finally:
        if exports:
            exports.close()
    if not changes:
        ida_kernwin.warning("No changed functions match these options. Press Ctrl+Shift+B to change them.")
        return
    labels = dc.database_labels(*paths)[:: 1 if order == "primary-secondary" else -1]
    # IDA only focuses an open chooser that has the same title, so close it first.
    if _shown is not None:
        _shown.Close()
    _shown = chooser_class()(bindiff, changes, order, labels)
    _shown.show()
    up, down = sum(c.delta > 0 for c in changes), sum(c.delta < 0 for c in changes)
    print(
        f"[diaphora-changes] {len(changes)} matches, {up} up, {down} down, "
        f"{len(changes) - up - down} with the same BB count: {' -> '.join(labels)}"
    )


def run():
    try:
        show_changes()
    except Exception as exc:
        traceback.print_exc()
        ida_kernwin.warning(f"Cannot list changed functions:\n{exc}")


class DiaphoraChangesHandler(ida_kernwin.action_handler_t):
    def activate(self, _context):
        run()
        return 1

    def update(self, _context):
        return ida_kernwin.AST_ENABLE_ALWAYS


class DiaphoraChangesPlugin(ida_idaapi.plugin_t):
    flags = ida_idaapi.PLUGIN_KEEP
    comment = "List the Diaphora matches whose code changed"
    help = "Load Diaphora results, then press Ctrl+Shift+B"
    wanted_name = "Diaphora changes"
    wanted_hotkey = ""

    def init(self):
        ida_kernwin.unregister_action(ACTION)
        label, handler = "Diaphora changes...", DiaphoraChangesHandler()
        ida_kernwin.register_action(ida_kernwin.action_desc_t(ACTION, label, handler, "Ctrl+Shift+B"))
        print("[diaphora-changes] ready: press Ctrl+Shift+B (Control, not Command, on macOS)")
        return ida_idaapi.PLUGIN_KEEP

    def run(self, _argument):
        run()

    def term(self):
        ida_kernwin.unregister_action(ACTION)


def PLUGIN_ENTRY():
    return DiaphoraChangesPlugin()


if __name__ == "__main__":
    run()
