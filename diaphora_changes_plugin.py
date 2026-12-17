"""IDA plugin: list the loaded Diaphora matches whose code changed.

Ctrl+Shift+B asks for filter options, the same ones as the CLI, and remembers them.
On macOS it is Control+Shift+B, not Command.
"""

from __future__ import annotations

import difflib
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
                ["Line", 7], ["Score", 6], ["Type", 10], [f"Left address ({labels[0]})", 18], ["Left name", 38],
                [f"Right address ({labels[1]})", 18], ["Right name", 38], ["Ratio", 8],
                ["BB left", 8], ["BB right", 8], ["Delta", 8], ["Delta %", 8],
                ["Description", 35], ["Evidence", 60], ["Why", 40],
            ]
            diaphora_ida.Choose.__init__(self, title, columns, diaphora_ida.Choose.CH_MULTI)
            self.items = [c.item for c in changes]

        def OnGetLine(self, n):
            c = self.changes[n]
            return [
                f"{n:05d}", f"{c.score:.1f}", c.match_type, c.left_address, c.left_name, c.right_address,
                c.right_name, f"{c.ratio:.3f}", str(c.left_bblocks), str(c.right_bblocks),
                f"{c.delta:+d}", f"{c.delta_pct:.1f}%", c.description,
                c.evidence.summary() if c.evidence else "", "; ".join(c.why),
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
            # Diaphora's commands put the primary database on the left. When the
            # list is reoriented, these commands are rebuilt with the sides swapped.
            swapped = self.order == "secondary-primary"
            commands = {
                getattr(self, "cmd_diff_c", None): lambda c: self.text_diff(c, "pseudocode", True),
            }
            if swapped:
                commands.update({
                    getattr(self, "cmd_diff_c_patch", None): lambda c: self.text_diff(c, "pseudocode", False),
                    getattr(self, "cmd_diff_asm", None): lambda c: self.text_diff(c, "assembly", True),
                    getattr(self, "cmd_diff_asm_patch", None): lambda c: self.text_diff(c, "assembly", False),
                    getattr(self, "cmd_diff_microcode", None): lambda c: self.text_diff(c, "microcode", True),
                    getattr(self, "cmd_diff_graph", None): lambda c: self.graph_diff(c, "native", "Graph"),
                    getattr(self, "cmd_diff_graph_microcode", None):
                        lambda c: self.graph_diff(c, "microcode", "Microcode graph"),
                    getattr(self, "cmd_diff_external", None): self.external_diff,
                })
            handler = commands.get(command) if command is not None else None
            if handler is None or not 0 <= n < len(self.changes):
                return super().OnCommand(n, command)
            handler(self.changes[n])
            return True

        def oriented(self, pair):
            return pair if self.order == "primary-secondary" else pair[::-1]

        def text_diff(self, c, field, side_by_side):
            label = {"pseudocode": "pseudo-code"}.get(field, field)
            pair = self.bindiff.get_sources_diff_data(
                c.item[1], c.item[3], field, error_func=ida_kernwin.warning, error_label=label,
            )
            if pair is None:
                return
            left, right = self.oriented(pair)
            if field == "pseudocode":
                lines = lambda side: f"{side['prototype'] or ''}\n{side['pseudocode'] or ''}".split("\n")  # noqa: E731
                lexer = diaphora_ida.CppLexer()
            else:
                prettify = getattr(self.bindiff, "prettify_asm", lambda text: text)
                lines = lambda side: (  # noqa: E731
                    f"{side['name']} proc near\n{prettify(side[field])}\n{side['name']} endp".split("\n")
                )
                lexer = diaphora_ida.NasmLexer()
            formatter = diaphora_ida.HtmlFormatter(
                style=diaphora_ida.get_style(), noclasses=True, linenos=False, nobackground=True
            )
            if side_by_side:
                html = diaphora_ida.CHtmlDiff().make_file(lines(left), lines(right), formatter, lexer)
            else:
                patch = list(difflib.unified_diff(lines(left), lines(right), *self.labels, lineterm=""))[2:]
                html = diaphora_ida.highlight("\n".join(patch), diaphora_ida.DiffLexer(), formatter)
            viewer = diaphora_ida.CHtmlViewer()
            kind = "Patch" if not side_by_side else "Diff"
            viewer.Show(html, f"{kind} {label} [{' -> '.join(self.labels)}] {left['name']} - {right['name']}")
            self.viewers.append(viewer)

        def graph_diff(self, c, asm_type, prefix):
            ea1, ea2 = int(c.item[1], 16), int(c.item[3], 16)
            graph1 = self.bindiff.get_graph(str(ea1), True, asm_type)
            graph2 = self.bindiff.get_graph(str(ea2), False, asm_type)
            if graph1 == ({}, {}) or graph2 == ({}, {}):
                ida_kernwin.warning("Sorry, graph information is not available for one of the databases.")
                return
            colours = self.bindiff.compare_graphs(graph1, graph2)
            names = (c.item[2], c.item[4])
            sides = [
                (f"{prefix} for {name} ({label})", graph, colour)
                for name, label, graph, colour in zip(
                    names, self.oriented(self.labels), (graph1, graph2), colours
                )
            ]
            (title1, g1, c1), (title2, g2, c2) = self.oriented(sides)
            viewers = diaphora_ida.CDiffGraphViewer(title1, g1, c1), diaphora_ida.CDiffGraphViewer(title2, g2, c2)
            show_pair = getattr(self.bindiff, "show_graph_pair", None)
            if show_pair is not None:
                show_pair(viewers[0], viewers[1], title1, title2)
            else:
                for viewer in viewers:
                    viewer.Show()
            self.viewers.extend(viewers)

        def external_diff(self, c):
            # diff_external writes the primary buffer to $1. Swap the buffers so $1 is the left side.
            run = getattr(self.bindiff, "run_external_diff_tool", None)
            if run is None:
                return self.bindiff.diff_external(c.item)
            self.bindiff.run_external_diff_tool = (
                lambda buf1, buf2, ea1, ea2, ext, line: run(buf2, buf1, ea2, ea1, ext, line)
            )
            try:
                return self.bindiff.diff_external(c.item)
            finally:
                del self.bindiff.run_external_diff_tool

    return Chooser


def database_paths(bindiff):
    return getattr(bindiff, "db_name", None), getattr(bindiff, "last_diff_db", None)


def results_hint():
    """Return a path whose folder may hold relative export paths: the open IDB."""
    try:
        import ida_loader

        path = ida_loader.get_path(ida_loader.PATH_TYPE_IDB)
    except (ImportError, AttributeError):
        return None
    return Path(path) if path else None


def export_files(bindiff, results=None):
    """Find both export databases.

    SQLite reports the absolute files that Diaphora attached. Otherwise the
    recorded paths are tried against the folder of *results*, then as given.
    """
    attached = {}
    cursor = getattr(bindiff, "db_cursor", None)
    if cursor is not None:
        try:
            cur = cursor()
            try:
                attached = {row[1]: row[2] for row in cur.execute("PRAGMA database_list")}
            finally:
                cur.close()
        except Exception:  # noqa: BLE001 - fall back to the recorded paths
            attached = {}
    files = []
    for schema, recorded in zip(("main", "diff"), database_paths(bindiff)):
        found = dc.find_export(attached.get(schema) or "")
        files.append(found or dc.find_export(str(recorded or ""), results))
    return files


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
    order, reason = dc.explain_order(options.order, *paths)
    exports, files = None, export_files(bindiff, results_hint())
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
        f"{len(changes) - up - down} with the same BB count: {' -> '.join(labels)} ({reason})"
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
