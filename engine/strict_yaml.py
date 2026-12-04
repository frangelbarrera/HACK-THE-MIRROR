"""Backward-compatible re-export of :mod:`twin.strict_yaml`.

The strict YAML loader lives in ``twin`` (the domain layer) so that the twin
package does not depend on ``engine``. Engine modules and tests that imported
``engine.strict_yaml`` keep working through this shim; new code should import
from ``twin.strict_yaml`` directly.
"""

from twin.strict_yaml import _UniqueKeySafeLoader, load_yaml_text

__all__ = ["load_yaml_text", "_UniqueKeySafeLoader"]
