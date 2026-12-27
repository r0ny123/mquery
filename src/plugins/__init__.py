from typing import Any, Iterable, List, Type, Optional
from importlib import import_module
import logging

from ..config import app_config
from ..metadata import MetadataPlugin
from ..db import Database


def parse_plugin_list(plugins: str) -> List[str]:
    """Parses and validates a plugin list into a list of non-empty components
    divided by `,`.

    >>> parse_plugin_list("plugins.Test:A, plugins.Other:A")
    ["plugins.Test:A", "plugins.Other:A"]

    >>> parse_plugin_list("")
    []

    :param plugins: String with a list of comma separated plugins
    :return: List of plugins, with no unnecessary spaces.
    """
    result = []
    for desc in plugins.split(","):
        desc = desc.strip()
        if not desc:
            continue
        assert ":" in desc
        result.append(desc)
    return result


def load_plugins(specs: List[str]) -> List[Type[MetadataPlugin]]:
    result = []
    for spec in specs:
        module, classname = spec.split(":")
        moduleobj = import_module(module)
        result.append(getattr(moduleobj, classname))
    return result


def changes_bytes(plugins: Iterable[Any]) -> bool:
    """Do any of these filters (classes or instances) scan other bytes
    than the index read?"""
    return any(
        p.is_filter and not getattr(p, "keeps_bytes", False) for p in plugins
    )


def keep_bytes(names: Optional[Iterable[str]]) -> bool:
    """Do all plugins of these names, as a worker group reports the ones it
    runs, scan the very bytes the index read? One that isn't configured
    here can't be asked, so it counts as one that doesn't."""
    here = load_plugins(parse_plugin_list(app_config.mquery.plugins))
    return set(names or ()) <= {
        plugin.get_name() for plugin in here if not changes_bytes([plugin])
    }


class PluginManager:
    def __init__(self, spec: str, db: Database) -> None:
        self.plugin_classes = load_plugins(parse_plugin_list(spec))

        active_plugins = []
        for plugin_class in self.plugin_classes:
            plugin_name = plugin_class.get_name()
            plugin_config = db.get_plugin_config(plugin_name)
            try:
                active_plugins.append(plugin_class(db, plugin_config))
                logging.debug("Loaded plugin %s", plugin_name)
            except Exception:
                logging.exception("Failed to load %s plugin", plugin_name)
        self.active_plugins = active_plugins

    def filter(self, orig_name: str) -> Optional[str]:
        """Runs all available filter plugins on the provided file.
        Returns new file path, or None. User should call cleanup() later.
        """
        current_path = orig_name
        for plugin in self.active_plugins:
            if not plugin.is_filter:
                continue

            new_path = plugin.filter(orig_name, current_path)
            if new_path is None:
                return None
            if not isinstance(new_path, str) or not new_path.strip():
                raise RuntimeError(
                    f"Plugin {plugin.get_name()} returned an invalid file path"
                )

            current_path = new_path

        return current_path

    @property
    def changes_bytes(self) -> bool:
        """Does a filter scan other bytes than the index read? Asked of the
        configured filters: one that failed to start here may run on
        another worker."""
        return changes_bytes(self.plugin_classes)

    def pin(self, pinned_ns: Optional[int]) -> None:
        """Tell the plugins when the search they work for was pinned."""
        for plugin in self.active_plugins:
            plugin.pinned_ns = pinned_ns

    def cleanup(self) -> None:
        """Clean up all plugin state. Worth stressing that plugins are *not* thread
        safe, and running filter() and cleanup() from different threads will cause
        problems. Running a plugin multiple times before the cleanup should be ok.
        """
        for plugin in self.active_plugins:
            plugin.cleanup()
