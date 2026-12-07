"""What perception hands to the planner: the window, the page context and its input fields.

No field values are ever read: a FieldSet describes *where* to type, never *what*.
Every perception source (AT-SPI, OCR, camera/VLM) returns the same FieldSet.
"""
from dataclasses import asdict, dataclass, field
from typing import List, Optional


@dataclass
class Field:
    id: str                       # f0, f1, ... in document order (fill plan field id)
    role: str                     # "text" | "password" | "spin" | "combo"
    name: str = ""                # accessible name (label, aria-label or placeholder)
    label: str = ""               # text of the LABELLED_BY targets
    placeholder: str = ""
    description: str = ""
    input_type: str = ""          # HTML input type as exposed (text, email, tel, password, ...)
    html_id: str = ""
    required: bool = False
    focused: bool = False
    heading: str = ""             # nearest heading above the field
    near_text: str = ""           # nearest other text above the field
    path: List[int] = field(default_factory=list)   # child-index path from the window frame
    bbox: Optional[List[int]] = None                 # x, y, w, h (source-specific coordinates)

    def best_label(self):
        return self.label or self.name or self.placeholder or self.description


@dataclass
class FieldSet:
    source: str                         # "atspi" | "ocr" | "vlm"
    app_kind: str = "native"            # "browser" | "native" | "terminal"
    app_name: str = ""
    window_title: str = ""
    url: Optional[str] = None
    domain: Optional[str] = None
    page_title: str = ""
    headings: List[str] = field(default_factory=list)
    texts: List[str] = field(default_factory=list)  # short visible strings, document order
    fields: List[Field] = field(default_factory=list)
    skipped_hidden: int = 0             # input fields ignored because hidden / off-screen
    window: dict = field(default_factory=dict)      # how to find the window again (source-specific)
    warnings: List[str] = field(default_factory=list)
    refusal: str = ""                    # set when the window must never be filled (sudo, polkit, ...)
    terminal_prompt: bool = False        # the one field is a terminal waiting at a prompt
    alerts: List[str] = field(default_factory=list)    # text of alert / status elements ("Incorrect password")
    buttons: List[str] = field(default_factory=list)   # names of push buttons and links (never clicked)
    busy: bool = False                   # the document is still loading
    timing_ms: dict = field(default_factory=dict)

    def field_by_id(self, fid):
        for f in self.fields:
            if f.id == fid:
                return f
        raise KeyError(fid)

    def to_dict(self):
        return asdict(self)
