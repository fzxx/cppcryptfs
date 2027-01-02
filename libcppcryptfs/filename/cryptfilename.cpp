/*
cppcryptfs : user-mode cryptographic virtual overlay filesystem.

Copyright (C) 2016-2026 Bailey Brown (github.com/bailey27/cppcryptfs)

cppcryptfs is based on the design of gocryptfs (github.com/rfjakob/gocryptfs)

The MIT License (MIT)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
*/

#include "stdafx.h"

#include <string>


#include "crypt/cryptdefs.h"
#include "crypt/crypt.h"
#include "config/cryptconfig.h"
#include "context/cryptcontext.h"
#include "cryptfilename.h"
#include "util/fileutil.h"
#include "util/pad16.h"

#ifdef _WIN32
#include <Shlwapi.h>
#endif




static const WCHAR longname_prefix[] = LONGNAME_PREFIX_W;
static const WCHAR longname_suffix[] = LONGNAME_SUFFIX_W;


bool is_long_name(const WCHAR *filename)
{
	wstring path = filename;

	size_t last_slash = path.find_last_of('\\');
	if (last_slash != wstring::npos) {
		filename = &path[last_slash + 1];
	} 
	return !wcsncmp(filename, longname_prefix, sizeof(longname_prefix) / sizeof(longname_prefix[0]) - 1);
}

bool is_long_name_file(const WCHAR *filename)
{
	size_t len = wcslen(filename);

	return len > (LONGNAME_PREFIX_LEN + LONGNAME_SUFFIX_LEN) && !wcsncmp(filename, LONGNAME_PREFIX_W, LONGNAME_PREFIX_LEN) && !wcscmp(filename + len - LONGNAME_SUFFIX_LEN, LONGNAME_SUFFIX_W);
}

bool is_long_name_backup_file(const WCHAR *filename)
{
	size_t len = wcslen(filename);

	return len > (LONGNAME_PREFIX_LEN + LONGNAME_BACKUP_SUFFIX_LEN) && !wcsncmp(filename, LONGNAME_PREFIX_W, LONGNAME_PREFIX_LEN) && !wcscmp(filename + len - LONGNAME_BACKUP_SUFFIX_LEN, LONGNAME_BACKUP_SUFFIX_W);
}

bool 
derive_path_iv(CryptContext *con, const WCHAR *path, unsigned char *iv, const char *type)
{

	//DbgPrint(L"derive_path_iv path = %s, type = %S\n", path, type);

	const bool type_is_diriv = strcmp(type, TYPE_DIRIV) == 0;

	if (type_is_diriv && !con->GetConfig()->DirIV())
	{
		// must be using deterministic names
		memset(iv, 0, DIR_IV_LEN);
		return true;
	}

	wstring wpath;

	const WCHAR *pathstr = path;

	if (*pathstr == '\\' || *pathstr == '/')
		pathstr++;

	wpath = pathstr;

	if (wpath.length() > 0) {
		if (wpath[wpath.length() - 1] == '\\' || wpath[wpath.length() - 1] == '/')
			wpath.erase(wpath.length() - 1);
	}

	int i;
	int len = (int)wpath.length();
	for (i = 0; i < len; i++) {
		if (wpath[i] == '\\')
			wpath[i] = '/';
	}

	string utf8path;

	if (!unicode_to_utf8(&wpath[0], utf8path))
		return false;

	bool bRet = true;

	TempBuffer<BYTE, 4096> buffer;

	BYTE *pbuf = NULL;

	try {
		int typelen = (int)strlen(type);
		int bufsize = (int)(utf8path.length() + 1 + typelen);
		pbuf = buffer.get(bufsize);
		if (!pbuf)
			throw(-1);
		memcpy(pbuf, &utf8path[0], utf8path.length() + 1);
		memcpy(pbuf + utf8path.length() + 1, type, typelen);
		BYTE hash[SHA256_LEN];
		if (!sha256(pbuf, bufsize, hash))
			throw(-1);

		memcpy(iv, hash, DIR_IV_LEN);  // all iv's are 16 bytes (DIR_IV_LEN)

	} catch (...) {
		bRet = false;
	}

	return bRet;
}


const WCHAR * // returns base64-encoded, encrypted filename
encrypt_filename(const CryptContext *con, const unsigned char *dir_iv, const WCHAR *filename, wstring& storage, string *actual_encrypted)
{
	string utf8_str;

	const WCHAR *rs = NULL;

	if (con->GetConfig()->m_PlaintextNames) {
		storage = filename;
		return storage.c_str();
	}

	wstring file_without_stream;
	wstring stream;

	bool have_stream = get_file_stream(filename, &file_without_stream, &stream);

	if (!unicode_to_utf8(file_without_stream.c_str(), utf8_str)) {
		DbgPrint(L"\tencrypt_filename: unicode_to_utf8 failed : %s\n", file_without_stream.c_str());
		return NULL;
	}
	
	if (con->GetConfig()->m_EMENames) {
	
		TempBuffer<BYTE, MAX_FILENAME_LEN+1> padded;

		int paddedLen = 0;
		
		if (!pad16((BYTE*)utf8_str.c_str(), (int)utf8_str.size(), paddedLen, padded)) {
			DbgPrint(L"\tencrypt_filename: pad16 failed : %S\n", utf8_str.c_str());
			return NULL;
		}

		EmeBuffer_t buffer;

		if (!EmeTransform(&con->m_eme, (BYTE*)dir_iv, padded.get(), paddedLen, true, buffer)) {
			DbgPrint(L"\tencrypt_filename: EmeTransform failed : %s\n", file_without_stream.c_str());
			return NULL;
		}

		BYTE* ct = buffer.get();

		rs = base64_encode(ct, paddedLen, storage, true, !con->GetConfig()->m_Raw64);		

		if (!rs) {
			DbgPrint(L"\tencrypt_filename: base64_encode failed : %s\n", file_without_stream.c_str());
			return NULL;
		}		

	} else {
		// CBC names no longer supported
		DbgPrint(L"\tencrypt_filename: CPC names no longer supported\n");
		return NULL;	
	}

	if (con->GetConfig()->m_LongNames && storage.length() > static_cast<size_t>(con->GetConfig()->m_LongNameMax)) {
		string utf8;
		if (!unicode_to_utf8(storage.c_str(), utf8)) {
			DbgPrint(L"\tencrypt_filename: unicode_to_utf8 failed for longname : %s\n", storage.c_str());
			return NULL;
		}
		if (actual_encrypted) {
			*actual_encrypted = utf8;
		}
		BYTE sum[32];
		if (!sha256(utf8, sum)) {
			DbgPrint(L"ecnrypt_filename: long name sha256 failed: %S\n", utf8.c_str());
			return NULL;
		}
		wstring base64_sum;
		if (!base64_encode(sum, sizeof(sum), base64_sum, true, !con->GetConfig()->m_Raw64)) {
			DbgPrint(L"\tencrypt_filename: base64_encode failed for longname sum: %s\n", storage.c_str());
			return NULL;
		}
		storage = longname_prefix;
		storage += base64_sum;

		rs = storage.c_str();
	}

	if (have_stream && rs) {
		wstring enc_stream;
		if (encrypt_stream_name(con, dir_iv, stream.c_str(), enc_stream)) {
			storage += enc_stream;
			rs = storage.c_str();
		} else {
			storage = L"";
			DbgPrint(L"\tencrypt_filename: failed to encrypt sctream name: ", stream.c_str());
			rs = NULL;
		}
		
	}

	return rs;
}

class ValidFileNameCharChecker
{
private:
	bool invalid_lut[128];
public:
	ValidFileNameCharChecker()
	{
		memset(invalid_lut, 0, sizeof(invalid_lut));

		invalid_lut['<'] = true; // (less than)
		invalid_lut['>'] = true; // (greater than)
		invalid_lut[':'] = true; // (colon)
		invalid_lut['"'] = true; // (double quote)
		invalid_lut['/'] = true; // (forward slash)
		invalid_lut['\\'] = true; // (backslash)
		invalid_lut['|'] = true; // (vertical bar or pipe)
		invalid_lut['?'] = true; // (question mark)
		invalid_lut['*'] = true; // (asterisk)		
	}

	virtual ~ValidFileNameCharChecker() = default;

	// disallow copying
	ValidFileNameCharChecker(ValidFileNameCharChecker const&) = delete;
	void operator=(ValidFileNameCharChecker const&) = delete;

	bool is_valid(const WCHAR* s, bool bStream) const
	{
		if (!s)
			return false;

		// from https://docs.microsoft.com/en-us/windows/win32/fileio/naming-a-file

		for (; *s; s++) {
			static_assert(sizeof(WCHAR) <= sizeof(size_t), "cannot fit a WCHAR in a size_t");
			size_t c = static_cast<size_t>(*s);
			// control chars are allowed only in stream names
			if (!bStream && c >= 1 && c <= 31)
				return false;
			// chars outside 7-bit ascii are all allowed
			if (c > 127)
				continue;
			if (invalid_lut[c])
				return false;
		}
		return true;
	}
	
};


// read the encrypted name stored in a gocryptfs longname .name file. the
// file is opened without creating it, so a missing .name file is reported
// instead of being replaced by an empty one
static bool
read_long_name_file(const wstring& path, wstring& enc_name)
{
	char buf[4096];

	HANDLE hFile = ::CreateFile(path.c_str(), GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);

	if (hFile == INVALID_HANDLE_VALUE)
		return false;

	DWORD nRead = 0;

	BOOL read_ok = ::ReadFile(hFile, buf, sizeof(buf) - 1, &nRead, NULL);

	::CloseHandle(hFile);

	if (!read_ok || nRead < 1)
		return false;

	buf[nRead] = '\0';

	return utf8_to_unicode(buf, enc_name) != NULL;
}

// the base64 sha256 part of a gocryptfs.longname.<hash>.name path
static bool
get_long_name_hash(const wstring& name_path, wstring& hash)
{
	const WCHAR *slash = wcsrchr(name_path.c_str(), '\\');

	wstring base;

	if (slash)
		base = slash + 1;
	else
		base = name_path;

	const size_t prefix_len = sizeof(LONGNAME_PREFIX_W) / sizeof(WCHAR) - 1;
	const size_t suffix_len = sizeof(LONGNAME_SUFFIX_W) / sizeof(WCHAR) - 1;

	if (base.size() <= prefix_len + suffix_len
		|| wcsncmp(base.c_str(), LONGNAME_PREFIX_W, prefix_len)
		|| wcscmp(base.c_str() + base.size() - suffix_len, LONGNAME_SUFFIX_W))
		return false;

	hash = base.substr(prefix_len, base.size() - prefix_len - suffix_len);

	return true;
}

// true when the encrypted name stored in a .name file hashes to the hash in
// the long name, following encrypt_filename()
static bool
long_name_hash_matches(const wstring& hash, const wstring& enc_name, const CryptConfig *config)
{
	string utf8;

	if (!unicode_to_utf8(enc_name.c_str(), utf8))
		return false;

	BYTE sum[SHA256_LEN];

	if (!sha256(utf8, sum))
		return false;

	wstring sum_hash;

	if (!base64_encode(sum, sizeof(sum), sum_hash, true, !config->m_Raw64))
		return false;

	return sum_hash == hash;
}

// keep a .bak copy next to a .name file, so a lost .name file can be
// recovered. only runs when the fs asked for longname backups and is not
// mounted read-only.
// known_enc_name is the encrypted name the caller has already read from the
// .name file and checked, so the file isn't read again here
static void
ensure_long_name_backup(CryptContext *con, const wstring& name_path, const wstring& known_enc_name = wstring())
{
	if (!con || !con->GetConfig()->m_LongNameBackups || con->m_read_only)
		return;

	wstring enc_name = known_enc_name;

	if (enc_name.size() < 1) {

		wstring hash;

		if (!get_long_name_hash(name_path, hash))
			return;

		// only copy a .name file whose contents match the hash in its file name,
		// so a damaged primary can't become a damaged backup
		if (!read_long_name_file(name_path, enc_name) || !long_name_hash_matches(hash, enc_name, con->GetConfig()))
			return;
	}

	wstring bak = bak_file_path(name_path);

	// the backup is only usable while it holds the same encrypted name as the
	// primary, so an empty or foreign one is replaced and a later recovery
	// still finds the name
	wstring bak_name;

	if (read_long_name_file(bak, bak_name) && bak_name == enc_name)
		return;

	copy_file_to_bak(name_path);
}

// put the .bak copy back in place of a missing or damaged .name file
static void
restore_long_name_from_bak(CryptContext *con, const wstring& name_path)
{
	if (con && con->m_read_only)
		return;

	restore_file_from_bak(name_path);
}

// decode an encrypted name (the text stored in a .name file, or the encrypted
// name itself) and write the plaintext name to storage. the stream suffix, if
// any, is decrypted and appended too. returns false if the text is not a valid
// encrypted name
static bool
decrypt_encrypted_name(CryptContext *con, const BYTE *dir_iv, const wstring& enc_name,
	const wstring& stream, bool have_stream, wstring& storage)
{
	static ValidFileNameCharChecker char_checker;

	vector<unsigned char> ctstorage;

	if (!base64_decode(enc_name.c_str(), ctstorage, true, !con->GetConfig()->m_Raw64))
		return false;

	if (ctstorage.size() < 1)
		return false;

	if (!con->GetConfig()->m_EMENames) {
		// CBC names no longer supported
		return false;
	}

	EmeBuffer_t buffer;

	if (!EmeTransform(&con->m_eme, (BYTE*)dir_iv, &ctstorage[0], (int)ctstorage.size(), false, buffer))
		return false;

	BYTE* pt = buffer.get();

	int origLen = unPad16(pt, (int)ctstorage.size());

	if (origLen < 0)
		return false;

	pt[origLen] = '\0';

	const WCHAR *ws = utf8_to_unicode((const char *)pt, storage);

	if (!char_checker.is_valid(ws, false))
		return false;

	if (have_stream && ws) {
		wstring dec_stream;
		if (decrypt_stream_name(con, dir_iv, stream.c_str(), dec_stream)) {
			if (!char_checker.is_valid(dec_stream.c_str(), true)) {
				storage += L":"; // if failure use invalid empty stream name
			} else {
				storage += dec_stream;
			}
		} else {
			storage += L":"; // if failure use invalid empty stream name
		}
	}

	return true;
}


const WCHAR * // returns UNICODE plaintext filename
decrypt_filename(CryptContext *con, const BYTE *dir_iv, const WCHAR *path, const WCHAR *filename, wstring& storage)
{
	if (con->GetConfig()->m_PlaintextNames) {
		storage = filename;
		return &storage[0];
	}

	wstring file_without_stream;
	wstring stream;

	bool have_stream = get_file_stream(filename, &file_without_stream, &stream);

	if (!wcsncmp(file_without_stream.c_str(), longname_prefix, sizeof(longname_prefix)/sizeof(longname_prefix[0])-1)) {

		if (con->GetConfig()->m_reverse) {
			if (decrypt_reverse_longname(con, file_without_stream.c_str(), path, dir_iv, storage))
				return &storage[0];
			else
				return nullptr;
		}

		wstring fullpath = path;
		if (fullpath[fullpath.size() - 1] != '\\')
			fullpath.push_back('\\');

		fullpath += file_without_stream.c_str();
		fullpath += longname_suffix;

		wstring bak_path = bak_file_path(fullpath);

		wstring hash;

		if (!get_long_name_hash(fullpath, hash))
			return NULL;

		// the .name file holds the encrypted name this long entry stands for.
		// when the .name file is missing or its contents don't decrypt, the
		// .bak copy next to it is tried instead, so the entry stays accessible
		for (int attempt = 0; attempt < 2; attempt++) {

			wstring enc_name;

			if (!read_long_name_file(attempt ? bak_path : fullpath, enc_name))
				continue;

			// the file name carries the sha256 of the encrypted name, so a
			// stale or foreign .name/.name.bak can't stand in for another
			// entry's name
			if (!long_name_hash_matches(hash, enc_name, con->GetConfig()))
				continue;

			if (!decrypt_encrypted_name(con, dir_iv, enc_name, stream, have_stream, storage))
				continue;

			if (attempt)
				restore_long_name_from_bak(con, fullpath);
			else
				ensure_long_name_backup(con, fullpath, enc_name);

			return storage.c_str();
		}

		return NULL;
	}

	if (!decrypt_encrypted_name(con, dir_iv, file_without_stream, stream, have_stream, storage))
		return NULL;

	return storage.c_str();
}

static const WCHAR *
extract_lfn_base64_hash(const WCHAR *lfn, wstring& storage)
{
	storage.clear();

	storage.reserve(50);

	const WCHAR *p = lfn + sizeof(LONGNAME_PREFIX_W) / sizeof(WCHAR) - 1;

	while (*p && *p != '.')
		storage.push_back(*p++);

	return &storage[0];
}	


const WCHAR *
decrypt_reverse_longname(CryptContext *con, LPCWSTR filename, LPCWSTR plain_path, const BYTE *dir_iv, wstring& decrypted_name)
{
	HANDLE hFind = INVALID_HANDLE_VALUE;
	bool found = false;

	try {
		
		wstring storage = plain_path;

		wstring base64_hash;
		if (!extract_lfn_base64_hash(filename /* &s[0] */, base64_hash))
			throw(-1);
		wstring lfn_path;
		if (con->m_lfn_cache.lookup(&base64_hash[0], &lfn_path, NULL)) {
			const WCHAR *ps = wcsrchr(&lfn_path[0], '\\');
			decrypted_name = ps ? ps + 1 : &lfn_path[0];
			found = true;
		} else {
			// go through all the files in the dir
			// if the name is long enough to be a long file name (> 175 chars in utf8)
			// then encrypt it and see if it matches the one we're looking for

			// store any we generate in the lfn cache for later use

			WIN32_FIND_DATA fdata;
			wstring findspec = storage;
			findspec += L"*";
			hFind = FindFirstFile(&findspec[0], &fdata);
			if (hFind == INVALID_HANDLE_VALUE)
				throw(-1);

			string utf8name;
			wstring find_enc;
			string actual_encrypted;
			wstring find_base64_hash;
			wstring find_path;

			do {

				if (!wcscmp(fdata.cFileName, L".") || !wcscmp(fdata.cFileName, L".."))
					continue;
				
				if (!unicode_to_utf8(fdata.cFileName, utf8name))
					throw(-1);

				if (utf8name.length() <= static_cast<size_t>(con->m_shortNameMax))
					continue;				

				if (!encrypt_filename(con, dir_iv, fdata.cFileName, find_enc, &actual_encrypted))
					throw(-1);
	
				extract_lfn_base64_hash(&find_enc[0], find_base64_hash);

				find_path = storage;
				find_path += fdata.cFileName;

				con->m_lfn_cache.store_if_not_there(&find_base64_hash[0], &find_path[0], &actual_encrypted[0]);

				if (find_base64_hash == base64_hash) {
					decrypted_name = fdata.cFileName;
					found = true;
					break;
				}
			} while (FindNextFile(hFind, &fdata));

			FindClose(hFind);
			hFind = NULL;

		}
	} catch (...) {
		found = false;
	}

	if (hFind && hFind != INVALID_HANDLE_VALUE)
		FindClose(hFind);

	if (found)
		return &decrypted_name[0];
	else
		return NULL;

}

const WCHAR * // get decrypted path (used only in reverse mode)
decrypt_path(CryptContext *con, const WCHAR *path, wstring& storage)
{
	const WCHAR *rval = NULL;

	HANDLE hFind = NULL;

	CryptConfig *config = con->GetConfig();

	bool done = false;

	try {

		if (!config->m_reverse)
			throw(-1);

		storage = config->GetBaseDir();

		if (config->m_PlaintextNames || (path[0] == '\\' && path[1] == '\0')) {

			storage += path;

		} else {

			KeyDecryptor kdc(&config->m_keybuf_manager);

			// we can short-circuit the process in the case where the final file or dir is a long file name
			// and it is found in the long file name (lfn) cache

			const WCHAR *last_elem = wcsrchr(path, '\\');

			if (last_elem) {
				last_elem++;
				if (is_long_name(last_elem)) {
					wstring base64_hash;
					if (!extract_lfn_base64_hash(&last_elem[0], base64_hash)) {
						throw(-1);
					}
					wstring lfn_path;
					if (con->m_lfn_cache.lookup(&base64_hash[0], &storage, NULL)) {
						done = true;
					}
				}
			}

	

			if (!done) {

				wstring diriv_path = L"";

				if (*path && path[0] == '\\') {
					storage.push_back('\\');
					path++;
				}

				const TCHAR *p = path;


				unsigned char dir_iv[DIR_IV_LEN];


				if (!derive_path_iv(con, &diriv_path[0], dir_iv, TYPE_DIRIV))
					throw(-1);

				if (!con->GetConfig()->m_EMENames) {
					// CBC names no longer supported
					throw(-1);
				}

				wstring s;

				wstring uni_plain_elem;

				while (*p) {

					s.clear();

					uni_plain_elem.clear();

					while (*p && *p != '\\') {
						diriv_path.push_back(*p);
						s.push_back(*p++);
					}

					if (!is_long_name(&s[0])) {
						if (!decrypt_filename(con, dir_iv, &storage[0], &s[0], uni_plain_elem)) {
							throw(-1);
						}
					} else {
						if (!decrypt_reverse_longname(con, &s[0], &storage[0], dir_iv, uni_plain_elem))
							throw(-1);
					}

					storage.append(uni_plain_elem);

					if (*p) {
						diriv_path.push_back(*p);
						storage.push_back(*p++); // append slash

						if (!derive_path_iv(con, &diriv_path[0], dir_iv, TYPE_DIRIV))
							throw(-1);

					}

				}
			}
		}

		rval = &storage[0];

	} catch (...) {
		rval = NULL;
	}

	if (hFind && hFind != INVALID_HANDLE_VALUE)
		FindClose(hFind);

	return rval;
}

const WCHAR* // get decrypted path (used only by the --transform flag)
unencrypt_path(CryptContext* con, const WCHAR* path, wstring& storage)
{
	const WCHAR* rval = NULL;

	HANDLE hFind = NULL;

	CryptConfig* config = con->GetConfig();

	bool done = false;

	try {

		if (0 && !config->m_reverse)
			throw(-1);

		storage.clear();

		if (config->m_PlaintextNames || (path[0] == '\\' && path[1] == '\0')) {

			storage += path;

		} else {

			KeyDecryptor kdc(&config->m_keybuf_manager);

			// in reverse mode we can short-circuit the process in the case where the final file or dir is a long file name
			// and it is found in the long file name (lfn) cache

			if (config->m_reverse) {
				const WCHAR* last_elem = wcsrchr(path, '\\');

				if (last_elem) {
					last_elem++;
					if (is_long_name(last_elem)) {
						wstring base64_hash;
						if (!extract_lfn_base64_hash(&last_elem[0], base64_hash)) {
							throw(-1);
						}
						wstring lfn_path;
						if (con->m_lfn_cache.lookup(&base64_hash[0], &storage, NULL)) {
							done = true;
						}
					}
				}
			}

			if (!done) {

				wstring diriv_path = L"";

				if (!config->m_reverse) {
					diriv_path = config->m_basedir + L"\\";
				}

				if (*path && path[0] == '\\') {
					storage.push_back('\\');
					path++;
				}

				const TCHAR* p = path;

				unsigned char dir_iv[DIR_IV_LEN];

				if (config->m_reverse) {
					if (!derive_path_iv(con, &diriv_path[0], dir_iv, TYPE_DIRIV))
						throw(-1);
				} else {
					if (!get_dir_iv(con, diriv_path.c_str(), dir_iv))
						throw(-1);
				}

				if (!con->GetConfig()->m_EMENames) {
					// CBC names no longer supported
					throw(-1);
				}

				wstring s;

				wstring uni_plain_elem;

				wstring last_diriv_path;

				while (*p) {

					s.clear();

					uni_plain_elem.clear();

					last_diriv_path = diriv_path;

					while (*p && *p != '\\') {
						diriv_path.push_back(*p);
						s.push_back(*p++);
					}

					if (!config->m_reverse || !is_long_name(&s[0])) {
						if (!decrypt_filename(con, dir_iv, last_diriv_path.c_str(), s.c_str(), uni_plain_elem)) {
							throw(-1);
						}
					} else {
						if (!decrypt_reverse_longname(con, &s[0], &storage[0], dir_iv, uni_plain_elem))
							throw(-1);
					}

					storage.append(uni_plain_elem);

					if (*p) {
						diriv_path.push_back(*p);
						storage.push_back(*p++); // append slash

						if (config->m_reverse) {
							if (!derive_path_iv(con, &diriv_path[0], dir_iv, TYPE_DIRIV)) {
								throw(-1);
							}
						} else {
							if (!get_dir_iv(con, diriv_path.c_str(), dir_iv)) {
								throw(-1);
							}
						}
					}
				}
			}
		}

		rval = &storage[0];

	} catch (...) {
		rval = NULL;
	}

	if (hFind && hFind != INVALID_HANDLE_VALUE)
		FindClose(hFind);

	return rval;
}


const WCHAR * // get encrypted path
encrypt_path(CryptContext *con, const WCHAR *path, wstring& storage, string *actual_encrypted)
{

	storage.clear();
	storage.reserve(wcslen(path) * 2);

	const WCHAR *rval = NULL;

	CryptConfig *config = con->GetConfig();

	try {

		if (!config->m_reverse) {
			storage = config->GetBaseDir();
		}		

		if (config->m_PlaintextNames || (path[0] == '\\' && path[1] == '\0')) {

			storage += path;

		} else {

			KeyDecryptor kdc(&config->m_keybuf_manager);

			if (*path && path[0] == '\\') {
				storage.push_back('\\');
				path++;
			}

			const TCHAR* p = path;


			unsigned char dir_iv[DIR_IV_LEN];
#if 0
			if (!get_dir_iv(con, &storage[0], dir_iv))
				throw(L"get_dir_iv failed for " + storage);

#else
			if (config->m_reverse) {
				if (!derive_path_iv(con, &storage[0], dir_iv, TYPE_DIRIV))
					throw(L"get_dir_iv failed for " + storage);
			} else {
				if (!get_dir_iv(con, &storage[0], dir_iv))
					throw(L"get_dir_iv failed for " + storage);
			}
#endif

			if (!con->GetConfig()->m_EMENames) {
				// CBC names no longer supported
				throw(wstring(L"CBC names no longer supported"));
			}

			wstring s;

			wstring uni_crypt_elem;

			while (*p) {

				s.clear();

				uni_crypt_elem.clear();

				while (*p && *p != '\\') {
					s.push_back(*p++);
				}

				if (actual_encrypted)
					actual_encrypted->clear();

				if (!encrypt_filename(con, dir_iv, &s[0], uni_crypt_elem, actual_encrypted))
					throw(L"encrypt_filename failed: " + s);

				storage.append(uni_crypt_elem);

				if (*p) {
					storage.push_back(*p++); // append slash
#if 0
					if (!get_dir_iv(con, &storage[0], dir_iv))
						throw(L"get_dir_iv failed for " + storage);
#else
					if (config->m_reverse) {
						if (!derive_path_iv(con, &storage[0], dir_iv, TYPE_DIRIV))
							throw(L"get_dir_iv failed for " + storage);
					} else {
						if (!get_dir_iv(con, &storage[0], dir_iv))
							throw(L"get_dir_iv failed for " + storage);
					}
#endif
				}

			}
		}

		rval = &storage[0];

	} catch (const wstring& mes) {
		DbgPrint(L"\t%s\n", mes.c_str());
		rval = NULL;
	} catch (...) {
		rval = NULL;
	}
	
	return rval;

}

#ifdef _WIN32
bool write_encrypted_long_name(CryptContext *con, const WCHAR *filePath, const string& enc_data)
{
	if (enc_data.size() < 1)
		return false;

	if (!PathFileExists(filePath))
		return true;

	wstring path = filePath;

	if (path[path.size() - 1] == '\\')
		path.erase(path.size() - 1);

	path += longname_suffix;

	if (PathFileExists(&path[0])) {
		// already there. make sure the backup copy exists too, e.g. when the
		// fs was created before backups were turned on
		ensure_long_name_backup(con, path);
		return true;
	}

	HANDLE hFile = CreateFile(&path[0], GENERIC_WRITE, 0, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);

	if (hFile == INVALID_HANDLE_VALUE)
		return false;

	if (GetLastError() == ERROR_ALREADY_EXISTS) {
		CloseHandle(hFile);
		ensure_long_name_backup(con, path);
		return true;
	}

	DWORD nWritten = 0;

	if (!WriteFile(hFile, &enc_data[0], (DWORD)enc_data.size(), &nWritten, NULL)) {
		CloseHandle(hFile);
		return false;
	}

	CloseHandle(hFile);

	if (nWritten != enc_data.size())
		return false;

	// the encrypted name just written is known, so the backup copy doesn't
	// have to be checked against a fresh read of the file
	wstring enc_name;

	if (utf8_to_unicode(enc_data.c_str(), enc_name))
		ensure_long_name_backup(con, path, enc_name);
	else
		ensure_long_name_backup(con, path);

	return true;

}

#endif // _WIN32

bool
rt_is_config_file(CryptContext *con, LPCWSTR FileName)
{
	if (!con->GetConfig()->m_reverse)
		return false;
	else
		return *FileName == '\\' && !lstrcmpi(FileName + 1, CONFIG_NAME);
}

bool
rt_is_reverse_config_file(CryptContext *con, LPCWSTR FileName)
{
	if (!con->GetConfig()->m_reverse)
		return false;
	else
		return *FileName == '\\' && !lstrcmpi(FileName + 1, REVERSE_CONFIG_NAME);
}

bool
rt_is_dir_iv_file(CryptContext *con, LPCWSTR FileName)
{
	CryptConfig *cfg = con->GetConfig();

	if (!cfg->m_reverse || cfg->m_PlaintextNames || !cfg->DirIV())
		return false;

	const WCHAR *last_slash = wcsrchr(FileName, '\\');

	const WCHAR *str = last_slash ? last_slash + 1 : FileName;

	return !lstrcmpi(str, DIR_IV_NAME);
}

bool 
rt_is_name_file(CryptContext *con, LPCWSTR FileName)
{
	CryptConfig *cfg = con->GetConfig();

	if (!cfg->m_reverse || cfg->m_PlaintextNames || !cfg->m_LongNames)
		return false;

	const WCHAR *last_slash = wcsrchr(FileName, '\\');

	const WCHAR *str = last_slash ? last_slash + 1 : FileName;

	return is_long_name_file(str);
}

bool
rt_is_virtual_file(CryptContext *con, LPCWSTR FileName)
{
	return rt_is_dir_iv_file(con, FileName) || rt_is_name_file(con, FileName);
}

// drop the \\?\ prefix prepare_basedir() adds. the UNC form
// \\?\UNC\server\share becomes \\server\share, so the path compares equal
// to one the user wrote normally
static void
normalize_base_path(wstring& path)
{
	if (path.size() > 8 && !_wcsnicmp(path.c_str(), L"\\\\?\\UNC\\", 8)) {
		path = wstring(L"\\\\") + path.substr(8);
	} else if (path.size() > 4 && !wcsncmp(path.c_str(), L"\\\\?\\", 4)) {
		path.erase(0, 4);
	}
}

// turn a path into an absolute one. a relative --config path is resolved the
// way opening it does, against the current directory, so it compares equal to
// the directory it really points into
static bool
make_absolute_path(wstring& path)
{
	if (path.size() < 1)
		return false;

	wstring buf(path.size() + MAX_PATH, L'\0');

	DWORD n = ::GetFullPathNameW(path.c_str(), static_cast<DWORD>(buf.size()), &buf[0], NULL);

	if (n == 0)
		return false;

	if (n >= buf.size()) {
		buf.resize(n);
		n = ::GetFullPathNameW(path.c_str(), static_cast<DWORD>(buf.size()), &buf[0], NULL);
		if (n == 0 || n >= buf.size())
			return false;
	}

	buf.resize(n);
	path = buf;

	return true;
}

// true when the config file at path is a file of the base directory itself. a
// config in another directory is not part of the volume, so files carrying its
// name stay ordinary entries there
static bool
config_file_in_basedir(CryptConfig *cfg, const wstring& path)
{
	if (path.size() < 1 || cfg->m_basedir.size() < 1)
		return false;

	wstring config_path = path;
	wstring basedir = cfg->m_basedir;

	normalize_base_path(config_path);
	normalize_base_path(basedir);

	if (!make_absolute_path(config_path) || !make_absolute_path(basedir))
		return false;

	const WCHAR *slash = wcsrchr(config_path.c_str(), '\\');

	if (!slash)
		return false;

	// cut off the \name, which leaves the parent directory of the config
	config_path.erase(slash - config_path.c_str());

	// C:\ and C: are the same directory, so a drive root keeps its backslash
	// trimmed down to the colon
	while (config_path.size() > 2 && config_path[config_path.size() - 1] == '\\')
		config_path.erase(config_path.size() - 1);

	while (basedir.size() > 2 && basedir[basedir.size() - 1] == '\\')
		basedir.erase(basedir.size() - 1);

	return _wcsicmp(config_path.c_str(), basedir.c_str()) == 0;
}

// the config path the volume treats as its own. a config restored for this
// session is the .bak file standing in for the primary, so it is the primary
// path that names it
static void
config_primary_path(const CryptConfig *cfg, wstring& path)
{
	path = cfg->m_configPath;

	if (cfg->m_sessionOnlyRestore && path.size() > 4
		&& !_wcsnicmp(path.c_str() + path.size() - 4, L".bak", 4))
		path.erase(path.size() - 4);
}

// the file name part of a path, either separator allowed
static const WCHAR *
path_file_name(const wstring& path)
{
	const WCHAR *slash = wcsrchr(path.c_str(), '\\');

	const WCHAR *fwd = wcsrchr(path.c_str(), '/');

	if (fwd && (!slash || fwd > slash))
		slash = fwd;

	return slash ? slash + 1 : path.c_str();
}

// true when filename, a file of the base directory, is the config file of the
// volume or one of its copies: the file itself, its automatic .bak backup (see
// bak_file_path()) and the --recover rollback copy. the config may carry the
// default name or one chosen explicitly, and only a config inside the base
// directory has such files
bool
is_config_file_name(CryptContext *con, LPCWSTR filename)
{
	CryptConfig *cfg = con->GetConfig();

	if (cfg->m_configPath.size() < 1)
		return false;

	wstring path;

	config_primary_path(cfg, path);

	const wstring name = path_file_name(path);

	// cheap rejection first: only a name the config path can carry is worth
	// the path resolution below
	if (lstrcmpi(filename, name.c_str())
		&& lstrcmpi(filename, (name + L".bak").c_str())
		&& lstrcmpi(filename, (name + CONFIG_RECOVER_BAK_SUFFIX).c_str()))
		return false;

	return config_file_in_basedir(cfg, path);
}

// true when filename is the reverse config file the volume was read from, i.e.
// the file the mounted volume shows as gocryptfs.conf: it is the .bak copy
// while a config restored for this session stands in for the primary. a config
// path outside the base directory is not a file of the volume, so no name of
// it matches here
bool
is_reverse_config_filename(CryptContext *con, LPCWSTR filename)
{
	CryptConfig *cfg = con->GetConfig();

	if (!cfg->m_reverse || cfg->m_configPath.size() < 1)
		return false;

	if (lstrcmpi(filename, path_file_name(cfg->m_configPath)))
		return false;

	return config_file_in_basedir(cfg, cfg->m_configPath);
}

const WCHAR *
remove_longname_suffix(const WCHAR *filepath, wstring& storage)
{
	storage = filepath;

	size_t len = storage.length() - (sizeof(LONGNAME_SUFFIX_W) / sizeof(WCHAR) - 1);

	storage = storage.substr(0, len);

	return &storage[0];
}

bool
get_actual_encrypted(CryptContext *con, LPCWSTR FileName, string& actual_encrypted)
{
	
	wstring encrypted_name;

	if (!get_bare_filename(FileName, encrypted_name))
		return false;

	wstring base64_hash;

	if (extract_lfn_base64_hash(&encrypted_name[0], base64_hash)) {
		if (con->m_lfn_cache.lookup(&base64_hash[0], NULL, &actual_encrypted)) {
			return true;
		}
	}

	wstring dirpath;
	wstring decrypted_name;

	BYTE dir_iv[DIR_IV_LEN];

	if (!get_file_directory(FileName, dirpath))
		return false;

	if (!derive_path_iv(con, &dirpath[0], dir_iv, TYPE_DIRIV))
		return false;

	//encrypted_name = encrypted_name.substr(0, encrypted_name.length() - sizeof(LONGNAME_SUFFIX_W) / sizeof(WCHAR) - 1);

	if (!decrypt_filename(con, dir_iv, &dirpath[0], &encrypted_name[0], decrypted_name))
		return false;

	if (!encrypt_filename(con, dir_iv, &decrypted_name[0], encrypted_name, &actual_encrypted))
		return false;

	return true;
}

bool
get_bare_filename(LPCWSTR filepath, wstring& filename)
{
	size_t len = wcslen(filepath);

	if (len < 1)
		return false;

	const WCHAR *lastslash = wcsrchr(filepath, '\\');

	if (!lastslash)
		return true;

	filename = filepath;

	filename = filename.substr(lastslash - filepath + 1);

	return true;
}

bool 
get_file_directory(LPCWSTR filepath, wstring& dirpath)
{
	size_t len = wcslen(filepath);

	if (len < 1)
		return false;

	const WCHAR *lastslash = wcsrchr(filepath, '\\');

	if (!lastslash)
		return false;

	if (lastslash == filepath) {
		dirpath = L"\\";
		return true;
	} 

	dirpath = filepath;

	dirpath = dirpath.substr(0, lastslash - filepath);

	return true;
}

const WCHAR * // returns base64-encoded, encrypted stream name.  input stream name is expected to start with colon
encrypt_stream_name(const CryptContext *con, const unsigned char *dir_iv, const WCHAR *stream, wstring& storage)
{

	if (!stream || stream[0] != ':')
		return NULL;

	wstring stream_without_type;
	wstring type;

	if (!remove_stream_type(stream, stream_without_type, type))
		return NULL;

	LPCWSTR rs;
	
	if (stream_without_type.length() > 1) {
		rs = encrypt_filename(con, dir_iv, stream_without_type.c_str() + 1, storage, NULL);
	} else {
		storage = L"";
		rs = storage.c_str();
	}

	if (!rs) 
		return NULL;

	if (is_long_name(rs))
		return NULL;

	storage = L":" + storage + type;

	return storage.c_str();
}

const WCHAR * // returns UNICODE plaintext stream name.  input stream name is expected to start with colon
decrypt_stream_name(CryptContext *con, const BYTE *dir_iv, const WCHAR *stream, wstring& storage)
{
	if (!stream || stream[0] != ':')
		return NULL;

	if (is_long_name(stream + 1))
		return NULL;

	wstring stream_without_type;
	wstring type;

	if (!remove_stream_type(stream, stream_without_type, type))
		return NULL;

	LPCWSTR rs;
		
	if (stream_without_type.length() > 1) {
		rs = decrypt_filename(con, dir_iv, NULL, stream_without_type.c_str() + 1, storage);
	} else {
		storage = L"";
		rs = storage.c_str();
	}

	if (!rs)
		return NULL;

	storage = L":" + storage + type;

	return storage.c_str();
}