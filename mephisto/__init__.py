"""Shared, versioned contracts between Leviathan pipeline stages.

"Here I will bind myself to your service" - Goethe, Faust I

Mephisto owns the CVE handoff contract that the Collector produces and the
Builder consumes. Neither stage imports the other: both depend only on this
package. A consumer validates each incoming handoff against a supported
schema version and rejects malformed, withdrawn, or stale handoffs with an
explicit reason instead of guessing.
"""

from mephisto.faust import (
    HANDOFF_SCHEMA_VERSION as HANDOFF_SCHEMA_VERSION,
    SUPPORTED_HANDOFF_VERSIONS as SUPPORTED_HANDOFF_VERSIONS,
    Handoff as Handoff,
    HandoffRejected as HandoffRejected,
    check_currency as check_currency,
    validate_handoff as validate_handoff,
)
