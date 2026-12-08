/*
 * Copyright 2014 Andrew Ayer
 *
 * This file is part of git-crypt.
 *
 * git-crypt is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * git-crypt is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with git-crypt.  If not, see <http://www.gnu.org/licenses/>.
 *
 * Additional permission under GNU GPL version 3 section 7:
 *
 * If you modify the Program, or any covered work, by linking or
 * combining it with the OpenSSL project's OpenSSL library (or a
 * modified version of that library), containing parts covered by the
 * terms of the OpenSSL or SSLeay licenses, the licensors of the Program
 * grant you additional permission to convey the resulting work.
 * Corresponding Source for a non-source form of such a combination
 * shall include the source code for the parts of OpenSSL used as well
 * as that of the covered work.
 */

#include "gpg.hpp"
#include "util.hpp"
#include "commands.hpp"
#include <sstream>
#include <regex>

static std::string gpg_get_executable()
{
	std::string gpgbin = "sq";
	// try {
	// 	gpgbin = get_git_config("gpg.program");
	// } catch (...) {
	// }
	return gpgbin;
}
static std::string gpg_nth_column (const std::string& line, unsigned int col)
{
	std::string::size_type	pos = 0;

	for (unsigned int i = 0; i < col; ++i) {
		pos = line.find_first_of(':', pos);
		if (pos == std::string::npos) {
			throw Gpg_error("Malformed output from gpg");
		}
		pos = pos + 1;
	}

	const std::string::size_type	end_pos = line.find_first_of(':', pos);

	return end_pos != std::string::npos ?
	       line.substr(pos, end_pos - pos) :
	       line.substr(pos);
}

// given a key fingerprint, return the key's UID (e.g. "John Smith <jsmith@example.com>")
std::string gpg_get_uid (const std::string& fingerprint)
{
	// gpg --batch --with-colons --fixed-list-mode --list-keys 0x7A399B2DB06D039020CD1CE1D0F3702D61489532
	std::vector<std::string>	command;
	command.push_back(gpg_get_executable());
	command.push_back("inspect");
	command.push_back("--cert");
	command.push_back(fingerprint);
	std::stringstream		command_output;
    if (!successful_exit(exec_command(command, command_output))) {
        return "";
    }

    std::string line;
    while (std::getline(command_output, line)) {
        // Ignore indentation before the field label.
        const auto start = line.find_first_not_of(" \t");
        if (start == std::string::npos ||
            line.compare(start, 7, "UserID:") != 0) {
            continue;
        }

        const auto value_start = line.find_first_not_of(" \t", start + 7);
        if (value_start == std::string::npos) {
            return "";
        }

        // Remove a possible CR from CRLF line endings.
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }

        return line.substr(value_start);
    }

    return "";
}

// return a list of fingerprints of public keys matching the given search query (such as jsmith@example.com)
std::vector<std::string> gpg_lookup_key (const std::string& query)
{
	std::vector<std::string>	fingerprints;

	// gpg --batch --with-colons --fingerprint --list-keys jsmith@example.com
	std::vector<std::string>	command;
	command.push_back(gpg_get_executable());
	command.push_back("cert");
	command.push_back("list");
	command.push_back("--");
	command.push_back(query);
	std::stringstream		command_output;
    if (!successful_exit(exec_command(command, command_output))) {
        return {};
    }

    // Match primary certificate fingerprints, not indented subkeys.
    static const std::regex primary_fingerprint(
        R"(^ ?- ([0-9A-Fa-f]{40}|[0-9A-Fa-f]{64})\s*$)"
    );

    std::string line;
    std::smatch match;

    while (std::getline(command_output, line)) {
        if (std::regex_match(line, match, primary_fingerprint)) {
            fingerprints.push_back(match[1].str());
        }
    }

    return fingerprints;
}

std::vector<std::string> gpg_list_secret_keys ()
{
	// gpg --batch --with-colons --list-secret-keys --fingerprint
	std::vector<std::string>	command;
	command.push_back(gpg_get_executable());
	command.push_back("key");
	command.push_back("list");
	std::stringstream		command_output;
	if (!successful_exit(exec_command(command, command_output))) {
		throw Gpg_error("sq key list failed");
	}

	std::vector<std::string>	secret_keys;

    // Primary keys have zero or one leading space in your output.
    // Subkeys have deeper indentation and therefore do not match.
    static const std::regex primary_fingerprint(
        R"(^ ?- ([0-9A-Fa-f]{40}|[0-9A-Fa-f]{64})\s*$)"
    );

    std::string line;
    std::smatch match;

    while (std::getline(command_output, line)) {
        if (std::regex_match(line, match, primary_fingerprint)) {
            secret_keys.push_back(match[1].str());
        }
    }

    return secret_keys;
}

void gpg_encrypt_to_file (const std::string& filename, const std::string& recipient_fingerprint, bool key_is_trusted, const char* p, size_t len)
{
	// gpg --batch -o FILENAME -r RECIPIENT -e
	std::vector<std::string>	command;
	command.push_back(gpg_get_executable());
	command.push_back("encrypt");
	command.push_back("--batch");
	command.push_back("--binary");
	command.push_back("--without-signature");
	command.push_back("--for");
	command.push_back(recipient_fingerprint);
	command.push_back("--output");
	command.push_back(filename);
	// if (key_is_trusted) {
	// 	command.push_back("--trust-model");
	// 	command.push_back("always");
	// }
	if (!successful_exit(exec_command_with_input(command, p, len))) {
		throw Gpg_error("Failed to encrypt");
	}
}

void gpg_decrypt_from_file (const std::string& filename, std::ostream& output)
{
	// gpg -q -d FILENAME
	std::vector<std::string>	command;
	command.push_back(gpg_get_executable());
	command.push_back("decrypt");
	command.push_back(filename);
	if (!successful_exit(exec_command(command, output))) {
		throw Gpg_error("Failed to decrypt");
	}
}

