"""Unit test for audio_io.load_wav_pcm's error normalization: a corrupt/
non-WAV file must raise OSError (callers like relay_active.py's substitute-
file loader already catch OSError; wave.Error/EOFError are NOT OSError
subclasses, so without normalization a bad file would escape that catch)."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from securevoice.audio_io import load_wav_pcm


class TestLoadWavPcm(unittest.TestCase):
    def test_non_wav_file_raises_oserror(self):
        fd, path = tempfile.mkstemp(suffix=".wav")
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(b"this is not a WAV file, just plain bytes")
            with self.assertRaises(OSError):
                load_wav_pcm(path)
        finally:
            os.remove(path)

    def test_missing_file_raises_oserror(self):
        with self.assertRaises(OSError):
            load_wav_pcm(os.path.join(tempfile.gettempdir(), "definitely_does_not_exist_42.wav"))


if __name__ == "__main__":
    unittest.main()
