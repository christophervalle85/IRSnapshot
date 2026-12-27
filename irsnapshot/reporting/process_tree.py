"""Rich process-tree rendering with literal, control-safe artifact labels."""
from collections.abc import Callable
import re

from rich.cells import cell_len
from rich.console import Console, ConsoleOptions, RenderResult
from rich.text import Text
from rich.tree import Tree

from irsnapshot.models import ProcessArtifact, ProcessTree


MAX_INDENT_LEVELS = 10

# str.isprintable accepts these, but they draw nothing: joiners, fillers, variation
# selectors and the blank Braille pattern.
_BLANK = re.compile(
    '[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180d\u180f\u2800\u3164\ufe00-\ufe0f\uffa0'
    '\U00013441\U00013442\U00016fe4\U0001d159\U000e0100-\U000e01ef]')


def escape_hidden(value: str, escape: Callable[[str], str]) -> str:
    """Replace each control or invisible character with the code escape returns."""
    if value.isprintable() and not _BLANK.search(value):
        return value
    return ''.join(char if char.isprintable() and not _BLANK.match(char) else escape(char) for char in value)


def safe_text(value: str, encoding: str = 'utf-8') -> str:
    """Show control and invisible characters, and any the encoding lacks, as codes."""
    visible = escape_hidden(value, lambda char: char.encode('unicode_escape').decode('ascii'))
    return visible.encode(encoding, 'backslashreplace').decode(encoding)


def _columns(text: str) -> int:
    """Columns to reserve for this text: two for every character outside ASCII.

    Consoles disagree about those. Some give a combining mark a column of its own.
    """
    return sum(1 if char.isascii() else 2 for char in text)


def split_rows(text: str, width: int) -> list[str]:
    """Break one line into rows of at most `width` columns, between words where possible."""
    starts = [0]
    start = word = used = 0
    indent = len(text) - len(text.lstrip(' '))
    for index, char in enumerate(text):
        used += _columns(char)
        if char == ' ':
            continue
        if index > indent and text[index - 1] == ' ':
            word = index
        while used > width and index > start:
            cut = word
            if word <= start:
                # Inside a long word. A mark stays with the letter before it.
                cut = index
                while cut > start and cell_len(text[cut]) == 0:
                    cut -= 1
                cut = cut if cut > start else index
            starts.append(cut)
            start, used = cut, _columns(text[cut:index + 1])
    rows = [text[start:end] for start, end in zip(starts, [*starts[1:], len(text)])]
    # Only spaces at the end of a row can be left over, and they are not visible.
    return [row if _columns(row) <= width else row.rstrip(' ') for row in rows]


class MarkedText:
    """Text whose wrapped rows start with a marker, to tell them from new report lines."""

    def __init__(self, value: str, marker: str = '> ') -> None:
        self.value = value
        self.marker = marker

    def __rich_console__(self, console: Console, options: ConsoleOptions) -> RenderResult:
        first, *rest = split_rows(self.value, max(options.max_width - len(self.marker), 1))
        yield Text(first)
        for row in rest:
            yield Text(self.marker + row)


def render_process_tree(tree: ProcessTree, processes: list[ProcessArtifact], encoding: str = 'utf-8',
                        width: int = 80) -> Tree:
    tree = ProcessTree.model_validate(tree)
    records = [ProcessArtifact.model_validate(process) for process in processes]
    by_id = {process.artifact_id: process for process in records}
    nodes = {node.process_id: node for node in tree.nodes}
    if len(by_id) != len(records) or set(by_id) != set(nodes):
        raise ValueError('Tree and process inventory must contain exactly the same unique artifacts')
    root = Tree(Text('Processes'))
    # Each level takes 4 columns. Deeper processes keep the last indent, so names always have room.
    indented = max(1, min(MAX_INDENT_LEVELS, (width - 20) // 4))
    pending = [(ident, root, 1) for ident in reversed(tree.root_ids)]
    while pending:
        ident, parent, level = pending.pop()
        process, node = by_id[ident], nodes[ident]
        label = f'{safe_text(process.name or "unknown", encoding)} (PID {process.pid})'
        if node.parent_status not in ('root', 'linked'):
            label += f' [{node.parent_status}; reported PPID {process.ppid}]'
        if level > indented:
            label = f'[level {level}; parent PID {process.ppid}] {label}'
        branch = parent.add(MarkedText(label))
        below = branch if level < indented else parent
        pending.extend((child, below, level + 1) for child in reversed(node.child_ids))
    return root
