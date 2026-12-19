"""Unit tests for the FileMetadataObservation model and observe_file_metadata function."""

import os
import stat
import unittest
from unittest.mock import patch

from linsba.observations import FileMetadataObservation, observe_file_metadata


class TestFileMetadataObservation(unittest.TestCase):
    """Test suite for observe_file_metadata and FileMetadataObservation sanitization."""

    def setUp(self):
        # These tests model Linux stat results independently of the test runner OS.
        linux = patch("linsba.observations.platform.system", return_value="Linux")
        linux.start()
        self.addCleanup(linux.stop)

    def test_observe_regular_file_metadata(self):
        """Case 1: Regular file metadata extracts UID, GID, mode, and non-symlink status."""
        mock_stat = os.stat_result((
            stat.S_IFREG | 0o644,  # st_mode
            12345,                 # st_ino
            67890,                 # st_dev
            1,                     # st_nlink
            0,                     # st_uid
            0,                     # st_gid
            2048,                  # st_size
            1700000000,            # st_atime
            1700000000,            # st_mtime
            1700000000,            # st_ctime
        ))
        with patch("os.lstat", return_value=mock_stat):
            obs = observe_file_metadata("/etc/ssh/sshd_config")
            self.assertEqual(obs.source, "/etc/ssh/sshd_config")
            self.assertEqual(obs.uid, 0)
            self.assertEqual(obs.gid, 0)
            self.assertEqual(obs.mode, 0o644)
            self.assertFalse(obs.is_symlink)
            self.assertIsNone(obs.error)

    def test_observe_restrictive_mode_0600(self):
        """Case 2: Mode 0600 extracts exact permission bits."""
        mock_stat = os.stat_result((
            stat.S_IFREG | 0o600,
            1, 1, 1, 0, 0, 512, 0, 0, 0
        ))
        with patch("os.lstat", return_value=mock_stat):
            obs = observe_file_metadata("/etc/ssh/sshd_config")
            self.assertEqual(obs.mode, 0o600)
            self.assertEqual(obs.uid, 0)
            self.assertEqual(obs.gid, 0)

    def test_observe_symlink_detected(self):
        """Case 3: Symbolic link is detected via lstat without following target."""
        mock_stat = os.stat_result((
            stat.S_IFLNK | 0o777,
            1, 1, 1, 0, 0, 16, 0, 0, 0
        ))
        with patch("os.lstat", return_value=mock_stat):
            obs = observe_file_metadata("/etc/ssh/sshd_config")
            self.assertTrue(obs.is_symlink)
            self.assertEqual(obs.mode, 0o777)

    def test_observe_file_not_found_oserror(self):
        """Case 4: FileNotFoundError safely captured in observation error without throwing."""
        with patch("os.lstat", side_effect=FileNotFoundError("No such file or directory")):
            obs = observe_file_metadata("/non_existent/sshd_config")
            self.assertIsNotNone(obs.error)
            self.assertIn("No such file or directory", obs.error)
            self.assertIsNone(obs.uid)
            self.assertIsNone(obs.gid)
            self.assertIsNone(obs.mode)
            self.assertFalse(obs.is_symlink)

    def test_observe_permission_error(self):
        """Case 5: PermissionError safely captured in observation error."""
        with patch("os.lstat", side_effect=PermissionError("Permission denied")):
            obs = observe_file_metadata("/root/secret_config")
            self.assertIsNotNone(obs.error)
            self.assertIn("Permission denied", obs.error)
            self.assertIsNone(obs.uid)
            self.assertIsNone(obs.mode)

    def test_observe_stat_result_discarded_no_leakage(self):
        """Case 6: Stat result attributes (inode, device, size, timestamps) strictly not retained."""
        mock_stat = os.stat_result((
            stat.S_IFREG | 0o644,
            999999,  # sensitive inode
            888888,  # sensitive dev
            1,
            0,
            0,
            123456,  # sensitive size
            1712345678,
            1712345678,
            1712345678,
        ))
        with patch("os.lstat", return_value=mock_stat):
            obs = observe_file_metadata("/etc/ssh/sshd_config")
            # Only sanitized attributes exist in the dataclass
            expected_keys = {"is_regular", "is_directory", "source", "uid", "gid", "mode", "is_symlink", "error"}
            self.assertEqual(set(obs.__dict__.keys()), expected_keys)
            # Ensure none of the discarded fields leaked into string representations
            obs_repr = repr(obs)
            self.assertNotIn("999999", obs_repr)
            self.assertNotIn("888888", obs_repr)
            self.assertNotIn("123456", obs_repr)
            self.assertNotIn("1712345678", obs_repr)

    def test_observe_sanitizes_mode_bits(self):
        """Case 7: Mode retains only permission/special bits (0o7777), stripping file-type bits."""
        # stat.S_IFREG is 0o100000
        mock_stat = os.stat_result((
            stat.S_IFREG | 0o640,
            1, 1, 1, 0, 0, 100, 0, 0, 0
        ))
        with patch("os.lstat", return_value=mock_stat):
            obs = observe_file_metadata("/path/to/file")
            # Should be exactly 0o640, not (stat.S_IFREG | 0o640)
            self.assertEqual(obs.mode, 0o640)
            self.assertNotEqual(obs.mode, stat.S_IFREG | 0o640)


if __name__ == "__main__":
    unittest.main()
