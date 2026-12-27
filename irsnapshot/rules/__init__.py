"""The explicit, versioned offline rule catalog."""
from irsnapshot.rules.defender_rules import DEFENDER_RULES
from irsnapshot.rules.file_rules import FILE_RULES
from irsnapshot.rules.process_rules import PROCESS_RULES
from irsnapshot.rules.persistence_rules import PERSISTENCE_RULES

DEFAULT_RULES = PROCESS_RULES + PERSISTENCE_RULES + FILE_RULES + DEFENDER_RULES

__all__ = ['DEFAULT_RULES']
