#!/usr/bin/env python3
#
# Python-bindings des3_context type test script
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


class Des3ContextTypeTests(unittest.TestCase):
    """Tests the des3_context type."""

    def test_initialize(self):
        """Tests the __init__ function."""
        des3_context = pyfcrypto.des3_context()
        self.assertIsNotNone(des3_context)

    def test_set_key(self):
        """Tests the set_key function."""
        des3_context = pyfcrypto.des3_context()
        des3_context.set_key(b"0123456")

        with self.assertRaises(ValueError):
            des3_context.set_key(None)

    def test_crypt_des3_cbc(self):
        """Tests the crypt_des3_cbc function."""
        des3_context = pyfcrypto.des3_context()
        des3_context.set_key(b"This is a key123")

        encrypted_data = (
            b"e\x86k\t\x01W\xd7d\xe4\xa4\xb3~\x80\xd3\xc3\x7fq{E}:L\n .2\xd1\xcf"
            b"\x8a\xf1\xa0!"
        )

        decrypted_data = pyfcrypto.crypt_des3_cbc(
            des3_context, pyfcrypto.crypt_modes.DECRYPT, b"This IV!", encrypted_data
        )

        self.assertEqual(decrypted_data, b"This is secret encrypted text!!!")

        reencrypted_data = pyfcrypto.crypt_des3_cbc(
            des3_context, pyfcrypto.crypt_modes.ENCRYPT, b"This IV!", decrypted_data
        )

        self.assertEqual(reencrypted_data, encrypted_data)

    def test_crypt_des3_ecb(self):
        """Tests the crypt_des3_ecb function."""
        des3_context = pyfcrypto.des3_context()
        des3_context.set_key(b"\x01\xea\x97\xbfE\x1c\xa8\x15")

        encrypted_data = b"\xc2\r\x08\x10\x9a\x04\x04\xbf"
        expected_decrypted_data = b"@\x00\x00\x00\x01\x00\x00\x00"

        decrypted_data = pyfcrypto.crypt_des3_ecb(
            des3_context, pyfcrypto.crypt_modes.DECRYPT, encrypted_data
        )

        self.assertEqual(decrypted_data, expected_decrypted_data)

        reencrypted_data = pyfcrypto.crypt_des3_ecb(
            des3_context, pyfcrypto.crypt_modes.ENCRYPT, decrypted_data
        )

        self.assertEqual(reencrypted_data, encrypted_data)


if __name__ == "__main__":
    argument_parser = argparse.ArgumentParser()

    options, unknown_options = argument_parser.parse_known_args()
    unknown_options.insert(0, sys.argv[0])

    unittest.main(argv=unknown_options, verbosity=2)
