# RC companion CI checkpoint

f5ebafa, run 48641354802: real Cosign local signatures and tamper
rejection passed; real ZAP passive authored isolated web fixture passed.
SpotBugs invocation exited nonzero; cause not visible because ordinary
bounded_process deliberately discards stderr. Adjust launcher home and
plugin classpath, preserve diagnostics for the authored fixture only.
Do not treat this correction as acceptance until the new CI run passes.

Run 48641354793: 72 focused tests passed per Python 3.10 and 3.12.
Run 48641630006: Dependency-Track adapter regression passed both Python
environments; simulated protocol only, no live service yet.

No further Mac scans required in this batch. ScopeForge remains blocked
on the exact project/interface; no invented integration.
