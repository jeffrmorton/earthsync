"""Data export in standard geophysics formats."""

from __future__ import annotations

import csv
import io
import json


def export_peaks_csv(peaks: list[dict]) -> str:
    """Export peaks as CSV string.

    Args:
        peaks: List of peak records from the data store. Each record has
            'ts' (timestamp), 'stationId', and 'peaks' (list of peak dicts
            with 'freq', 'amp', 'q_factor', 'snr').

    Returns:
        CSV-formatted string with header row and one row per individual peak.
    """
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["timestamp", "station_id", "freq_hz", "amplitude", "q_factor", "snr_db"])
    for record in peaks:
        ts = record.get("ts", 0)
        station = record.get("stationId", "unknown")
        for peak in record.get("peaks", []):
            writer.writerow(
                [
                    ts,
                    station,
                    f"{peak.get('freq', 0):.4f}",
                    f"{peak.get('amp', 0):.6f}",
                    f"{peak.get('q_factor', '')}" if peak.get("q_factor") else "",
                    f"{peak.get('snr', ''):.1f}" if peak.get("snr") else "",
                ]
            )
    return output.getvalue()


def export_spectra_csv(
    spectrograms: list[dict],
    *,
    default_points: int = 1101,
    max_hz: float = 55.0,
) -> str:
    """Export spectrograms as CSV (one row per time step, columns = frequency bins).

    The frequency-bin column count and labels are derived from the actual
    spectrum length of the data so that exports stay aligned when the display
    grid is configured to a non-default resolution. When there is no data, the
    header falls back to ``default_points`` columns spanning 0..``max_hz``.

    Args:
        spectrograms: List of spectrogram records from the data store.
            Each record has 'timestamp_ms', 'station_id', and 'spectrogram'
            (list of float values).
        default_points: Header column count to use when there is no data.
        max_hz: Maximum display frequency; column spacing is ``max_hz/(n-1)``.

    Returns:
        CSV-formatted string with frequency-bin columns matching the data.
    """
    output = io.StringIO()
    writer = csv.writer(output)
    n_points = len(spectrograms[0].get("spectrogram", [])) if spectrograms else 0
    if n_points == 0:
        n_points = default_points
    spacing = max_hz / (n_points - 1) if n_points > 1 else 0.0
    writer.writerow(["timestamp", "station_id", *[f"{i * spacing:.2f}Hz" for i in range(n_points)]])
    for record in spectrograms:
        ts = record.get("timestamp_ms", 0)
        station = record.get("station_id", "unknown")
        spectrum = record.get("spectrogram", [])
        writer.writerow([ts, station, *[f"{v:.6f}" for v in spectrum]])
    return output.getvalue()


def export_peaks_json(peaks: list[dict]) -> str:
    """Export peaks as formatted JSON.

    Args:
        peaks: List of peak records from the data store.

    Returns:
        Pretty-printed JSON string.
    """
    return json.dumps(peaks, indent=2, default=str)
