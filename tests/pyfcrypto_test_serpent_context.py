#!/usr/bin/env python3
#
# Python-bindings serpent_context type test script
#
# Copyright (C) 2017-2026, Joachim Metz <joachim.metz@gmail.com>
#
# Refer to AUTHORS for acknowledgements.
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Lesser General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU Lesser General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

import argparse
import os
import sys
import unittest

import pyfcrypto


class SerpentContextTypeTests(unittest.TestCase):
    """Tests the serpent_context type."""

    def test_initialize(self):
        """Tests the __init__ function."""
        serpent_context = pyfcrypto.serpent_context()
        self.assertIsNotNone(serpent_context)

    def test_set_key(self):
        """Tests the set_key function."""
        serpent_context = pyfcrypto.serpent_context()
        serpent_context.set_key(b"0123456789abcdef")

        with self.assertRaises(ValueError):
            serpent_context.set_key(None)

    def test_crypt_serpent_ecb(self):
        """Tests the crypt_serpent_ecb function."""
        serpent_context = pyfcrypto.serpent_context()
        serpent_context.set_key(b"\x80" + (b"\x00" * 15))

        unencrypted_data = b"\x00" * 16
        expected_encrypted_data = b"&NT\x81\xef\xf4*F\x06\xab\xda\x06\xc0\xbf\xda="

        encrypted_data = pyfcrypto.crypt_serpent_ecb(
            serpent_context, pyfcrypto.crypt_modes.ENCRYPT, unencrypted_data
        )

        self.assertEqual(encrypted_data, expected_encrypted_data)

        decrypted_data = pyfcrypto.crypt_serpent_ecb(
            serpent_context, pyfcrypto.crypt_modes.DECRYPT, encrypted_data
        )

        self.assertEqual(decrypted_data, unencrypted_data)


if __name__ == "__main__":
    argument_parser = argparse.ArgumentParser()

    options, unknown_options = argument_parser.parse_known_args()
    unknown_options.insert(0, sys.argv[0])

    unittest.main(argv=unknown_options, verbosity=2)
