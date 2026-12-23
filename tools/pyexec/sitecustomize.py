"""Sandbox image startup hook: x tick labels that would print over each other are turned before a
chart is saved. It only acts once a program imports matplotlib; it does not import it itself."""

import importlib.abc
import importlib.util
import itertools
import sys
from importlib.machinery import ModuleSpec
from typing import Any


def turn_labels(fig: Any) -> None:
    for axis in fig.axes:
        fig.canvas.draw()  # tick texts and their boxes exist only after a draw
        renderer = fig.canvas.get_renderer()
        labels = [t for t in axis.get_xticklabels() if t.get_visible() and t.get_text()]
        boxes = sorted((t.get_window_extent(renderer) for t in labels), key=lambda b: b.x0)
        pairs = list(itertools.pairwise(boxes))
        if not any(a.x1 > b.x0 for a, b in pairs):
            continue
        # slanted labels stay apart only when their ticks are 1.45 line heights apart
        step = min((b.x0 + b.x1 - a.x0 - a.x1) / 2 for a, b in pairs)
        slant = step >= 1.45 * max(b.height for b in boxes)
        for t in labels:
            t.set_rotation_mode("anchor" if slant else None)
            t.set(rotation=45 if slant else 90, ha="right" if slant else "center")


def wrap(figure_class: Any) -> None:
    save = figure_class.savefig

    def savefig(self: Any, *args: Any, **kwargs: Any) -> Any:
        try:
            turn_labels(self)
        except Exception as e:  # noqa: BLE001 - only the looks: the chart is still saved
            print(f"chart labels not adjusted: {type(e).__name__}: {e}", file=sys.stderr)
        return save(self, *args, **kwargs)

    figure_class.savefig = savefig


class _Finder(importlib.abc.MetaPathFinder):
    def find_spec(self, name: str, path: Any, target: Any = None) -> ModuleSpec | None:
        if name != "matplotlib.figure":
            return None
        sys.meta_path.remove(self)
        spec = importlib.util.find_spec(name)
        assert spec is not None and spec.loader is not None
        load = spec.loader.exec_module

        def exec_module(module: Any) -> None:
            load(module)
            wrap(module.Figure)

        spec.loader.exec_module = exec_module  # type: ignore[method-assign]
        return spec


sys.meta_path.insert(0, _Finder())
