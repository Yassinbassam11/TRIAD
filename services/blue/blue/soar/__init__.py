"""SOAR containment (H-07, SRS M07-01 / M07-03): one action interface, vendor adapters, dry-run, verify, rollback.

`runner.run(action, adapter)` is the only way to act: it checks the lab guard and the never-block list first, logs
every step, verifies the effect and rolls back when the effect cannot be verified. Dry-run is the default.
The policy gate (O-05) decides *whether* to act; this package only carries the action out safely.
"""
