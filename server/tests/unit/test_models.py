"""Tests for Pydantic model validation bounds."""

import pytest
from earthsync_server.models import MAX_INGEST_SAMPLES, CalibrationData, IngestRequest
from pydantic import ValidationError


def _base(**overrides) -> dict:
    body = {
        "station_id": "det-001",
        "timestamp": "2025-01-01T00:00:00Z",
        "location": {"lat": 37.0, "lon": -3.4},
        "samples": [0.0, 1.0, 2.0],
        "sample_rate_hz": 256,
        "segment_duration_s": 10.0,
    }
    body.update(overrides)
    return body


def test_samples_within_cap_accepted():
    req = IngestRequest(**_base(samples=[0.0] * 100))
    assert len(req.samples) == 100


def test_samples_over_cap_rejected():
    with pytest.raises(ValidationError):
        IngestRequest(**_base(samples=[0.0] * (MAX_INGEST_SAMPLES + 1)))


def test_max_ingest_samples_covers_worst_case():
    """The cap must still admit the largest legitimate request (10kHz * 600s)."""
    assert MAX_INGEST_SAMPLES >= 10_000 * 600


def test_calibration_data_accepts_known_fields():
    cal = CalibrationData(gain=1.02, offset=0.1, sensor_type="induction_coil")
    assert cal.gain == 1.02
    assert cal.offset == 0.1
    assert cal.sensor_type == "induction_coil"


def test_calibration_data_rejects_extra_keys():
    with pytest.raises(ValidationError):
        CalibrationData(gain=1.0, bogus_field=123)


def test_calibration_data_caps_transfer_function_length():
    with pytest.raises(ValidationError):
        CalibrationData(transfer_function=[0.0] * 4097)


def test_calibration_data_caps_notes_length():
    with pytest.raises(ValidationError):
        CalibrationData(notes="x" * 1025)
