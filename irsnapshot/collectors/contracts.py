"""Typed internal Windows boundaries; importing these models never touches Windows."""
from enum import StrEnum
from typing import Annotated, Literal
from pydantic import Field, StrictBool, StrictInt, StrictStr
from irsnapshot.models import FileReason, Model, NonNegative, PathContext, TaskAction, TaskTrigger, Text, Timestamp


class AdapterIssue(Model):
    category: Literal['access_denied', 'disappeared', 'timeout', 'unavailable', 'parse_error', 'invalid_data', 'unexpected_error']
    message: Text
    target: StrictStr | None = None
    field: StrictStr | None = None
    exception_type: StrictStr | None = None


class SystemReading(Model):
    hostname: StrictStr | None = None
    windows_version: StrictStr | None = None
    architecture: StrictStr | None = None
    boot_time: Timestamp | None = None
    collector_username: StrictStr | None = None
    collector_sid: StrictStr | None = None
    elevated: StrictBool | None = None
    path_context: PathContext = Field(default_factory=PathContext)
    issues: list[AdapterIssue] = Field(default_factory=list)


class UserRecord(Model):
    name: Text
    domain: StrictStr | None = None
    sid: StrictStr | None = None
    source: Literal['current_token', 'logged_in_session', 'local_account', 'local_admin_member']
    enabled: StrictBool | None = None
    session_name: StrictStr | None = None
    logged_in_at: Timestamp | None = None
    member_of_sid: StrictStr | None = None


class TaskRecord(Model):
    name: Text
    task_path: Text
    state: StrictStr | None = None
    enabled: StrictBool | None = None
    principal: StrictStr | None = None
    actions: list[TaskAction] = Field(default_factory=list)
    triggers: list[TaskTrigger] = Field(default_factory=list)


class ShortcutRecord(Model):
    path: StrictStr
    target_path: StrictStr | None = None
    arguments: StrictStr | None = None


class DefenderReading(Model):
    running_mode: StrictStr | None = None
    service_enabled: StrictBool | None = None
    antivirus_enabled: StrictBool | None = None
    real_time_enabled: StrictBool | None = None
    definitions_updated_at: Timestamp | None = None


class DetectionRecord(Model):
    detection_id: StrictStr | None = None
    threat_id: StrictInt | None = None
    threat_name: StrictStr | None = None
    status_id: NonNegative | None = None
    action_succeeded: StrictBool | None = None
    additional_actions: NonNegative | None = None
    is_active: StrictBool | None = None
    did_execute: StrictBool | None = None
    process_name: StrictStr | None = None
    resources: list[StrictStr] = Field(default_factory=list)
    resources_left_out: NonNegative = 0
    text_shortened: StrictBool = False
    detected_at: Timestamp | None = None
    changed_at: Timestamp | None = None


class AllowedRecord(Model):
    threat_id: StrictInt | None = None
    threat_level: StrictStr | None = None
    action_id: NonNegative | None = None


class RunValue(Model):
    location: StrictStr
    entry_name: StrictStr
    command: StrictStr | None
    owner_sid: StrictStr | None
    registry_view: Literal['native', '32', '64']
    registry_value_type: StrictStr


class StartupFile(Model):
    path: StrictStr
    owner_sid: StrictStr | None = None


class FileReading(Model):
    """One attempt to hash a file. No reason means the whole file was read."""
    reason: FileReason | None = None
    size: NonNegative | None = None
    sha256: StrictStr | None = None
    final_path: StrictStr | None = None
    exception_type: StrictStr | None = None


class WindowsQuery(StrEnum):
    USERS = 'users'
    TASKS = 'tasks'
    SHORTCUTS = 'shortcuts'
    DEFENDER_STATUS = 'defender_status'
    DEFENDER_DETECTIONS = 'defender_detections'
    DEFENDER_ALLOWED = 'defender_allowed'


class NoInputs(Model):
    pass


class ShortcutInputs(Model):
    paths: list[StrictStr] = Field(default_factory=list)


QueryInputs = NoInputs | ShortcutInputs


class UsersResponse(Model):
    kind: Literal['users'] = 'users'
    items: list[UserRecord] = Field(default_factory=list)
    issues: list[AdapterIssue] = Field(default_factory=list)


class TasksResponse(Model):
    kind: Literal['tasks'] = 'tasks'
    items: list[TaskRecord] = Field(default_factory=list)
    issues: list[AdapterIssue] = Field(default_factory=list)


class ShortcutsResponse(Model):
    kind: Literal['shortcuts'] = 'shortcuts'
    items: list[ShortcutRecord] = Field(default_factory=list)
    issues: list[AdapterIssue] = Field(default_factory=list)


class DefenderStatusResponse(Model):
    kind: Literal['defender_status'] = 'defender_status'
    items: list[DefenderReading] = Field(default_factory=list)
    issues: list[AdapterIssue] = Field(default_factory=list)


class DefenderDetectionsResponse(Model):
    kind: Literal['defender_detections'] = 'defender_detections'
    items: list[DetectionRecord] = Field(default_factory=list)
    issues: list[AdapterIssue] = Field(default_factory=list)


class DefenderAllowedResponse(Model):
    kind: Literal['defender_allowed'] = 'defender_allowed'
    items: list[AllowedRecord] = Field(default_factory=list)
    issues: list[AdapterIssue] = Field(default_factory=list)


QueryResponse = Annotated[UsersResponse | TasksResponse | ShortcutsResponse | DefenderStatusResponse
                          | DefenderDetectionsResponse | DefenderAllowedResponse, Field(discriminator='kind')]


class RunResponse(Model):
    items: list[RunValue] = Field(default_factory=list)
    issues: list[AdapterIssue] = Field(default_factory=list)


class StartupResponse(Model):
    items: list[StartupFile] = Field(default_factory=list)
    issues: list[AdapterIssue] = Field(default_factory=list)
