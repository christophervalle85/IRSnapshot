"""Rich process-tree rendering with literal, control-safe artifact labels."""
from collections.abc import Callable
import re

from rich.text import Text
from rich.tree import Tree

from irsnapshot.models import ProcessArtifact, ProcessTree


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


def render_process_tree(tree: ProcessTree, processes: list[ProcessArtifact], encoding: str = 'utf-8') -> Tree:
    tree = ProcessTree.model_validate(tree)
    records = [ProcessArtifact.model_validate(process) for process in processes]
    by_id = {process.artifact_id: process for process in records}
    nodes = {node.process_id: node for node in tree.nodes}
    if len(by_id) != len(records) or set(by_id) != set(nodes):
        raise ValueError('Tree and process inventory must contain exactly the same unique artifacts')
    root = Tree(Text('Processes'))
    pending = [(ident, root) for ident in reversed(tree.root_ids)]
    while pending:
        ident, parent = pending.pop()
        process, node = by_id[ident], nodes[ident]
        label = f'{safe_text(process.name or "unknown", encoding)} (PID {process.pid})'
        if node.parent_status not in ('root', 'linked'):
            label += f' [{node.parent_status}; reported PPID {process.ppid}]'
        branch = parent.add(Text(label))
        pending.extend((child, branch) for child in reversed(node.child_ids))
    return root
