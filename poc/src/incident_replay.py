"""Rebuild normalized events from a materialized Incident (for investigator short-circuits)."""

from dataclasses import fields
from typing import List

from .models import Incident, NormalizedEvent


def normalized_events_from_incident(incident: Incident) -> List[NormalizedEvent]:
    keys = {f.name for f in fields(NormalizedEvent)}
    return [NormalizedEvent(**{k: snap["event"][k] for k in keys}) for snap in incident.feature_snapshots]
