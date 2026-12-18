from __future__ import annotations

import importlib
import pkgutil
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

from . import tools as tools_pkg


@dataclass
class Field:
    """Campo di input dichiarativo, renderizzato dalla GUI."""

    name: str
    label: str
    type: str = "text"  # text | number | select | checkbox
    required: bool = True
    default: Any = None
    placeholder: str = ""
    help: str = ""
    min: Optional[float] = None
    max: Optional[float] = None
    step: Optional[float] = None
    options: List[Dict[str, str]] = field(default_factory=list)
    validator: Optional[Callable[[Any], Optional[str]]] = None

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "label": self.label,
            "type": self.type,
            "required": self.required,
            "default": self.default,
            "placeholder": self.placeholder,
            "help": self.help,
            "min": self.min,
            "max": self.max,
            "step": self.step,
            "options": self.options,
        }


@dataclass
class Tool:
    """Definizione di uno strumento eseguibile dalla GUI."""

    id: str
    name: str
    description: str
    icon: str
    fields: List[Field]
    command: Callable[[Dict[str, Any]], List[str]]
    confirm: Optional[str] = None
    single_instance: bool = True

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "icon": self.icon,
            "confirm": self.confirm,
            "single_instance": self.single_instance,
            "fields": [f.to_dict() for f in self.fields],
        }

    def validate(self, raw: dict) -> tuple:
        values: Dict[str, Any] = {}
        errors: List[str] = []

        for f in self.fields:
            value = raw.get(f.name, f.default)

            if f.type == "checkbox":
                values[f.name] = bool(value)
                continue

            if value is None or (isinstance(value, str) and not value.strip()):
                if f.required:
                    errors.append(f"{f.label} è obbligatorio.")
                else:
                    values[f.name] = None
                continue

            if f.type == "number":
                try:
                    value = float(value)
                except (TypeError, ValueError):
                    errors.append(f"{f.label} deve essere un numero.")
                    continue
                if f.min is not None and value < f.min:
                    errors.append(f"{f.label} deve essere almeno {f.min:g}.")
                    continue
                if f.max is not None and value > f.max:
                    errors.append(f"{f.label} deve essere al massimo {f.max:g}.")
                    continue
            elif f.type == "select":
                allowed = {str(o.get("value")) for o in f.options}
                if str(value) not in allowed:
                    errors.append(f"{f.label}: valore non valido.")
                    continue
                value = str(value)
            else:
                value = str(value).strip()

            if f.validator:
                error = f.validator(value)
                if error:
                    errors.append(error)
                    continue

            values[f.name] = value

        return values, errors


def discover() -> Dict[str, Tool]:
    """Importa ogni modulo in app/tools e raccoglie la definizione TOOL."""
    registry: Dict[str, Tool] = {}

    for info in pkgutil.iter_modules(tools_pkg.__path__):
        if info.name.startswith("_"):
            continue
        module = importlib.import_module(f"{tools_pkg.__name__}.{info.name}")
        tool = getattr(module, "TOOL", None)
        if tool is None:
            continue
        if not isinstance(tool, Tool):
            raise RuntimeError(f"{module.__name__}.TOOL non è un Tool valido")
        if tool.id in registry:
            raise RuntimeError(f"Strumento duplicato: {tool.id}")
        registry[tool.id] = tool

    return registry
