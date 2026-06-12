"""Recon modules.

Each module exposes a uniform interface so the orchestrator can run them
individually or chained:

    class SomeModule(ReconModule):
        name = "shodan"
        phase = Phase.PASSIVE        # or Phase.ACTIVE
        def run(self, context) -> list[ResultRecord]: ...

Modules are added one at a time; this package starts empty by design.
"""
