"""Shared, versioned contracts between Leviathan pipeline stages.

"Here I will bind myself to your service" - Goethe, Faust I

Mephisto owns the CVE handoff contract that the Collector produces and the
Builder consumes. Neither stage imports the other: both depend only on this
package. A consumer validates each incoming handoff against a supported
schema version and rejects malformed, withdrawn, or stale handoffs with an
explicit reason instead of guessing. A handoff whose screening later needs a
person or a complete re-screen is held (``active_hold``) rather than
withdrawn; ``screening_summary`` gives the sources checked for a record.
``selection_decision`` returns the Collector's disclosure-age decision for
a handoff, which the Builder honors as made. ``wagner.study_config`` reads
the checked-in ``config.json`` shared by every stage.
"""

from mephisto.faust import (
    HANDOFF_SCHEMA_VERSION as HANDOFF_SCHEMA_VERSION,
    SUPPORTED_HANDOFF_VERSIONS as SUPPORTED_HANDOFF_VERSIONS,
    Handoff as Handoff,
    active_hold as active_hold,
    HandoffRejected as HandoffRejected,
    check_currency as check_currency,
    screening_summary as screening_summary,
    selection_decision as selection_decision,
    validate_handoff as validate_handoff,
)
