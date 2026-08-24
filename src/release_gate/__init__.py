"""DevSecOps release-gate agent: aggregates SAST/SCA/secret/container scan
findings, computes composite risk against policy, and makes a fail-closed
go/no-go release decision with a durable waiver lifecycle and compliance
audit reporting.
"""

__version__ = "0.1.0"
