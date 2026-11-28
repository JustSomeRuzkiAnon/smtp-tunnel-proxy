"""Explicit audio self-test for source and frozen builds; saves no audio data."""
import json
from pathlib import Path
import sys
import tempfile
import threading
import time
import traceback


def run(source_class, report_path, test_tone=False):
    report = {
        "frozen": bool(getattr(sys, "frozen", False)),
        "executable": sys.executable,
        "extraction_directory": getattr(sys, "_MEIPASS", None),
        "temp_directory": tempfile.gettempdir(),
        "ok": False,
    }
    source = None
    try:
        import numpy as np
        import soundcard as sc
        import sounddevice as sd

        report["numpy"] = np.__version__
        report["soundcard_header"] = (Path(sc.__file__).parent / "mediafoundation.py.h").is_file()
        report["portaudio"] = sd.get_portaudio_version()[1]
        report["speakers"] = [speaker.name for speaker in sc.all_speakers()]

        # Synthetic FFT calibration is separate from the live recorder.
        analysis = source_class()
        analysis._np = np
        analysis._prepare(48000)
        block = (0.1 * np.sin(2 * np.pi * 1000 * np.arange(analysis.block) / 48000)).astype("float32")
        analysis._analyse(block)
        expected = [i for i, (lo, hi) in enumerate(analysis._edges)
                    if lo <= 1000 * analysis.block / 48000 < hi]
        levels = analysis.levels()
        report["fft_tone_detected"] = bool(expected and max(levels[i] for i in expected) > 0.5)

        source = source_class()
        frames = [0]
        analyse = source._analyse

        def observed(data):
            frames[0] += len(data)
            analyse(data)

        source._analyse = observed
        opened, reason = source.start()
        report.update(capture_opened=opened, capture_mode=reason,
                      capture_device=source.device_name, attempts=source.attempts)
        if not opened:
            raise RuntimeError(source.last_error)

        player_errors = []
        player = None
        if test_tone:
            samples = (0.08 * np.sin(2 * np.pi * 1000 * np.arange(96000) / 48000)).astype("float32")
            stereo = np.column_stack((samples, samples))

            def play():
                try:
                    sc.default_speaker().play(stereo, samplerate=48000, channels=[0, 1])
                except Exception as exc:
                    player_errors.append(str(exc))

            player = threading.Thread(target=play, daemon=True)
            player.start()

        peak = 0.0
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            peak = max(peak, max(source.levels(), default=0.0))
            time.sleep(0.025)
        if player:
            player.join(timeout=2)
        report.update(captured_frames=frames[0], captured_peak=peak,
                      capture_error=source.last_error, test_tone=test_tone,
                      playback_errors=player_errors)
        report["ok"] = bool(report["fft_tone_detected"] and reason == "loopback"
                            and not source.last_error and not player_errors
                            and (not test_tone or (frames[0] > 0 and peak > 0.1)))
    except Exception:
        report["error"] = traceback.format_exc()
    finally:
        if source:
            source.stop()
        Path(report_path).write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    return 0 if report["ok"] else 1
