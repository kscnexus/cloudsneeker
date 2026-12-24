"""Preserve the database scheduler while applying deployment availability."""

from cloudsneeker_api.attack_paths import enabled_schedule
from django_celery_beat.schedulers import DatabaseScheduler


class DeploymentScheduler(DatabaseScheduler):
    def all_as_schedule(self):
        return enabled_schedule(super().all_as_schedule())
