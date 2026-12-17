"""Windows direct-host operations live in the platform crate."""

from crates.platform.python.windows_job import CREATE_SUSPENDED, Job, resume_primary_thread

__all__ = ["CREATE_SUSPENDED", "Job", "resume_primary_thread"]
