"""Process-tree reconstruction across GUID and PID/PPID relationships."""

from __future__ import annotations

from dataclasses import dataclass, field

from ..schema.events import ProcessEvent


@dataclass
class ProcessNode:
    event: ProcessEvent
    parent: ProcessNode | None = None
    children: list[ProcessNode] = field(default_factory=list)

    @property
    def depth(self) -> int:
        d = 1
        cur = self.parent
        while cur is not None:
            d += 1
            cur = cur.parent
        return d


class ProcessForest:
    def __init__(
        self,
        nodes_by_event: dict[str, ProcessNode],
        roots: list[ProcessNode],
    ) -> None:
        self.nodes_by_event = nodes_by_event
        self.roots = roots

    def get(self, event_id: str) -> ProcessNode | None:
        return self.nodes_by_event.get(event_id)

    def ancestors(self, event_id: str) -> list[ProcessNode]:
        """Return ancestors from root down to immediate parent."""
        node = self.get(event_id)
        if not node:
            return []
        chain: list[ProcessNode] = []
        cur = node.parent
        while cur is not None:
            chain.append(cur)
            cur = cur.parent
        chain.reverse()
        return chain

    def root_of(self, event_id: str) -> ProcessNode | None:
        node = self.get(event_id)
        if not node:
            return None
        cur = node
        while cur.parent is not None:
            cur = cur.parent
        return cur

    def descendants(self, event_id: str) -> list[ProcessNode]:
        """Return all child/grandchild nodes in breadth-first order."""
        node = self.get(event_id)
        if not node:
            return []
        out: list[ProcessNode] = []
        queue = list(node.children)
        while queue:
            cur = queue.pop(0)
            out.append(cur)
            queue.extend(cur.children)
        return out

    def render_ascii(
        self,
        root: ProcessNode,
        *,
        highlight_event_id: str | None = None,
    ) -> str:
        lines: list[str] = []

        def _fmt(node: ProcessNode) -> str:
            ev = node.event
            tag = "  <-- [TRIGGER]" if ev.event_id == highlight_event_id else ""
            cmd_preview = ev.cmdline if len(ev.cmdline) <= 100 else f"{ev.cmdline[:97]}..."
            return (
                f"[{ev.exe_name}] pid={ev.pid} ppid={ev.ppid} "
                f"user={ev.user} ({ev.integrity_level.value}) :: {cmd_preview}{tag}"
            )

        def _walk(node: ProcessNode, prefix: str, is_last: bool, is_root: bool) -> None:
            if is_root:
                lines.append(_fmt(node))
                child_prefix = ""
            else:
                connector = "└── " if is_last else "├── "
                lines.append(f"{prefix}{connector}{_fmt(node)}")
                child_prefix = prefix + ("    " if is_last else "│   ")
            for idx, child in enumerate(node.children):
                _walk(child, child_prefix, idx == len(node.children) - 1, False)

        _walk(root, "", True, True)
        return "\n".join(lines)

    def to_dict(
        self,
        root: ProcessNode,
        *,
        highlight_event_id: str | None = None,
    ) -> dict:
        ev = root.event
        return {
            "event_id": ev.event_id,
            "exe_name": ev.exe_name,
            "exe_path": ev.exe_path,
            "cmdline": ev.cmdline,
            "pid": ev.pid,
            "ppid": ev.ppid,
            "user": ev.user,
            "integrity": ev.integrity_level.value,
            "timestamp": ev.event_time.isoformat(),
            "highlighted": ev.event_id == highlight_event_id,
            "children": [
                self.to_dict(c, highlight_event_id=highlight_event_id) for c in root.children
            ],
        }


def build_process_forest(events: list[ProcessEvent]) -> ProcessForest:
    """Reconstruct per-host process trees using GUID links first, then PID/PPID."""
    nodes_by_event: dict[str, ProcessNode] = {}
    by_guid: dict[tuple[str, str], ProcessNode] = {}
    latest_by_pid: dict[tuple[str, int], ProcessNode] = {}
    roots: list[ProcessNode] = []

    for ev in sorted(events, key=lambda e: (e.event_time, e.pid)):
        node = ProcessNode(event=ev)
        nodes_by_event[ev.event_id] = node

        parent_node: ProcessNode | None = None
        if ev.parent_guid:
            parent_node = by_guid.get((ev.host, ev.parent_guid))

        if parent_node is None and ev.ppid > 0:
            candidate = latest_by_pid.get((ev.host, ev.ppid))
            if candidate is not None and candidate.event.event_time <= ev.event_time:
                if not ev.parent_name or candidate.event.exe_name == ev.parent_name:
                    parent_node = candidate

        if parent_node is not None and parent_node is not node:
            node.parent = parent_node
            parent_node.children.append(node)
        else:
            roots.append(node)

        by_guid[(ev.host, ev.process_guid)] = node
        latest_by_pid[(ev.host, ev.pid)] = node

    return ProcessForest(nodes_by_event=nodes_by_event, roots=roots)
