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

#ifdef _WIN32
#include "Shlwapi.h"
#endif

#include "crypt/cryptdefs.h"
#include "util/fileutil.h"
#include "filename/cryptfilename.h"

#include <string>
#include <vector>

#include "filename/dirivcache.h"

#ifdef _WIN32
// derive attributes for virtual reverse-mode diriv file from 
// the attributes of its directory
static DWORD 
VirtualAttributesDirIv(DWORD attr)
{
	attr &= ~(FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_NORMAL);
	attr |= FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_ARCHIVE;
	return attr;
}

// derive attributes for virtual reverse-mode longname name file
// from the attributes of its related file or directory
static DWORD
VirtualAttributesNameFile(DWORD attr)
{
	bool bForDir = (attr & FILE_ATTRIBUTE_DIRECTORY) != 0;
	attr &= ~FILE_ATTRIBUTE_DIRECTORY;
	if (attr == 0)
		attr = bForDir ? FILE_ATTRIBUTE_ARCHIVE : FILE_ATTRIBUTE_NORMAL;
	return attr;
}

#endif // _WIN32

bool
adjust_file_offset_down(LARGE_INTEGER& l, int overhead)
{
	long long offset = l.QuadPart;

	if (offset < 0)
		return false;

	if (offset == 0)
		return true;

	int cipherBS = PLAIN_BS + overhead;

	long long blocks = (offset - CIPHER_FILE_OVERHEAD + cipherBS - 1) / cipherBS;
	offset -= (blocks*overhead + CIPHER_FILE_OVERHEAD);
	if (offset < 0)
		return false;

	l.QuadPart = offset;

	return true;
}

bool
adjust_file_offset_up(LARGE_INTEGER& l, int overhead)
{
	long long offset = l.QuadPart;

	if (offset < 0)
		return false;

	if (offset == 0)
		return true;

	long long blocks = (offset + PLAIN_BS - 1) / PLAIN_BS;
	offset += (blocks*overhead + CIPHER_FILE_OVERHEAD);
	
	l.QuadPart = offset;

	return true;
}

bool adjust_file_size_down(LARGE_INTEGER& l, int overhead)
{
	return adjust_file_offset_down(l, overhead);
}

bool adjust_file_size_up(LARGE_INTEGER& l, int overhead)
{
	return adjust_file_offset_up(l, overhead);
}

bool
adjust_file_offset_up_truncate_zero(LARGE_INTEGER& l, int overhead)
{
	long long offset = l.QuadPart;

	if (offset < 0)
		return false;

	if (offset == 0) // truncate zero-length file to 0 bytes
		return true;

	long long blocks = (offset + PLAIN_BS - 1) / PLAIN_BS;
	offset += blocks*overhead + CIPHER_FILE_OVERHEAD;

	l.QuadPart = offset;

	return true;
}

#ifdef _WIN32

// open the diriv file at the given full path and read the IV plus its last write time
static bool
read_dir_iv_file(const wstring& path_str, unsigned char *diriv, FILETIME& LastWriteTime)
{
	HANDLE hfile = INVALID_HANDLE_VALUE;
	DWORD nRead = 0;

	bool caught_wstring = false;

	try {
		hfile = ::CreateFile(&path_str[0], GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);

		if (hfile == INVALID_HANDLE_VALUE) {
			auto lasterr =::GetLastError();
			throw(L"\terror opening diriv file " + path_str + L" lasterr = " + to_wstring(lasterr));
		}

		if (!::ReadFile(hfile, diriv, DIR_IV_LEN, &nRead, NULL)) {
			auto lasterr = ::GetLastError();
			throw(L"\terror reading diriv file " + path_str + L" lasterr = " + to_wstring(lasterr));
		}

		if (!::GetFileTime(hfile, NULL, NULL, &LastWriteTime)) {
			auto lasterr = ::GetLastError();
			throw(L"\terror getting filetime of diriv file " + path_str + L" lasterr = " + to_wstring(lasterr));
		}
	} catch (const wstring& mes) {
		DbgPrint(L"\tget_diriv: %s\n", mes.c_str());
		nRead = 0;
		caught_wstring = true;
	} catch (...) {
		nRead = 0;
	}

	if (hfile != INVALID_HANDLE_VALUE)
		::CloseHandle(hfile);

	if (!caught_wstring && nRead != DIR_IV_LEN) {
		DbgPrint(L"\tget_diriv read incorrect number of bytes from %s, read %u bytes instead of %u\n", path_str.c_str(), nRead, DIR_IV_LEN);
	}

	return nRead == DIR_IV_LEN;
}

// crc32 of a diriv. a diriv backup stores it after the IV, so a backup can be
// checked before it is used and told apart from a diriv that was damaged in
// place
static DWORD
diriv_crc32(const unsigned char *diriv)
{
	DWORD crc = 0xFFFFFFFFu;

	for (int i = 0; i < DIR_IV_LEN; i++) {
		crc ^= diriv[i];
		for (int bit = 0; bit < 8; bit++)
			crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
	}

	return ~crc;
}

// read a diriv backup at the given full path. the backup holds the IV followed
// by the crc32 of the IV; a backup written before the crc was added is just
// the 16 byte IV, which is accepted as it is.
// returns false when the file is missing, has another length or the crc does
// not match, i.e. when nothing in it can be trusted
static bool
read_dir_iv_backup_file(const wstring& path_str, unsigned char *diriv, FILETIME& LastWriteTime)
{
	// no backup next to the diriv is the normal case, so it isn't logged
	HANDLE hfile = ::CreateFile(path_str.c_str(), GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);

	if (hfile == INVALID_HANDLE_VALUE) {
		DWORD lasterr = ::GetLastError();
		if (lasterr != ERROR_FILE_NOT_FOUND && lasterr != ERROR_PATH_NOT_FOUND)
			DbgPrint(L"\tget_diriv: unable to open diriv backup file %s lasterr = %u\n", path_str.c_str(), lasterr);
		return false;
	}

	// one byte more than a backup holds, so a file that is too long is seen
	unsigned char buf[DIR_IV_BAK_LEN + 1];
	DWORD nRead = 0;
	FILETIME file_time{};

	BOOL ok = ::ReadFile(hfile, buf, sizeof(buf), &nRead, NULL);

	if (ok && !::GetFileTime(hfile, NULL, NULL, &file_time))
		ok = FALSE;

	DWORD lasterr = ok ? 0 : ::GetLastError();

	::CloseHandle(hfile);

	if (!ok) {
		DbgPrint(L"\tget_diriv: unable to read diriv backup file %s lasterr = %u\n", path_str.c_str(), lasterr);
		return false;
	}

	LastWriteTime = file_time;

	if (nRead != DIR_IV_LEN && nRead != static_cast<DWORD>(DIR_IV_BAK_LEN)) {
		DbgPrint(L"\tget_diriv: backup %s has an invalid length of %u bytes\n", path_str.c_str(), nRead);
		return false;
	}

	if (nRead == static_cast<DWORD>(DIR_IV_BAK_LEN)) {

		DWORD crc = 0;

		memcpy(&crc, buf + DIR_IV_LEN, sizeof(crc));

		if (crc != diriv_crc32(buf)) {
			DbgPrint(L"\tget_diriv: crc mismatch in %s\n", path_str.c_str());
			return false;
		}
	}

	memcpy(diriv, buf, DIR_IV_LEN);

	return true;
}

// copy src over dst through a temporary file so an interrupted copy can't
// leave a half-written dst behind. a read-only dst can be replaced.
bool
copy_file_atomic(const wstring& src, const wstring& dst)
{
	// the temp name carries the process and thread id, so two threads or two
	// programs restoring the same file at once can't interleave their copies
	// into one temp file
	wstring tmp_str = dst + L".tmp" + to_wstring(GetCurrentProcessId()) + L"_" + to_wstring(GetCurrentThreadId());

	DWORD tmp_attr = GetFileAttributes(tmp_str.c_str());

	if (tmp_attr != INVALID_FILE_ATTRIBUTES) {
		SetFileAttributes(tmp_str.c_str(), tmp_attr & ~(FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN));
	}

	DWORD dst_attr = GetFileAttributes(dst.c_str());

	bool had_dst = dst_attr != INVALID_FILE_ATTRIBUTES;

	if (had_dst && (dst_attr & (FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN))) {
		SetFileAttributes(dst.c_str(), dst_attr & ~(FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN));
	}

	if (!CopyFile(&src[0], &tmp_str[0], FALSE)) {
		DbgPrint(L"\tcopy_file_atomic: unable to copy %s to %s, lasterr = %u\n", src.c_str(), tmp_str.c_str(), GetLastError());
		DeleteFile(tmp_str.c_str());
		if (had_dst)
			SetFileAttributes(dst.c_str(), dst_attr);
		return false;
	}

	// CopyFile copies the source attributes, and the source may be read-only
	SetFileAttributes(tmp_str.c_str(), FILE_ATTRIBUTE_NORMAL);

	if (!MoveFileEx(&tmp_str[0], &dst[0], MOVEFILE_REPLACE_EXISTING)) {
		DbgPrint(L"\tcopy_file_atomic: unable to replace %s, lasterr = %u\n", dst.c_str(), GetLastError());
		DeleteFile(tmp_str.c_str());
		if (had_dst)
			SetFileAttributes(dst.c_str(), dst_attr);
		return false;
	}

	return true;
}

// true when both files exist and have the same contents
bool
files_are_identical(const wstring& path1, const wstring& path2)
{
	HANDLE h1 = ::CreateFile(path1.c_str(), GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);

	if (h1 == INVALID_HANDLE_VALUE)
		return false;

	HANDLE h2 = ::CreateFile(path2.c_str(), GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);

	if (h2 == INVALID_HANDLE_VALUE) {
		::CloseHandle(h1);
		return false;
	}

	bool identical = true;

	BYTE buf1[4096];
	BYTE buf2[4096];

	for (;;) {
		DWORD n1 = 0;
		DWORD n2 = 0;
		BOOL ok1 = ::ReadFile(h1, buf1, sizeof(buf1), &n1, NULL);
		BOOL ok2 = ::ReadFile(h2, buf2, sizeof(buf2), &n2, NULL);
		if (!ok1 || !ok2 || n1 != n2) {
			identical = false;
			break;
		}
		if (n1 == 0)
			break;
		if (memcmp(buf1, buf2, n1) != 0) {
			identical = false;
			break;
		}
	}

	::CloseHandle(h1);
	::CloseHandle(h2);

	return identical;
}

// the .bak copy kept next to the file it protects: <path>.bak
wstring
bak_file_path(const wstring& path)
{
	wstring bak_str = path;

	bak_str += L".bak";

	return bak_str;
}

// copy a file to its .bak copy. returns false when the copy couldn't be made.
bool
copy_file_to_bak(const wstring& path)
{
	wstring bak_str = bak_file_path(path);

	if (!copy_file_atomic(path, bak_str)) {
		DbgPrint(L"\tcopy_file_to_bak: unable to back up %s to %s\n", path.c_str(), bak_str.c_str());
		return false;
	}

	return true;
}

// copy the .bak copy of a file back over the file. returns false when the copy
// couldn't be made.
bool
restore_file_from_bak(const wstring& path)
{
	wstring bak_str = bak_file_path(path);

	if (!copy_file_atomic(bak_str, path)) {
		DbgPrint(L"\trestore_file_from_bak: unable to restore %s from %s\n", path.c_str(), bak_str.c_str());
		return false;
	}

	DbgPrint(L"\trestore_file_from_bak: restored %s from %s\n", path.c_str(), bak_str.c_str());

	return true;
}

// delete the .bak copy of a file. the attributes that keep a backup from being
// deleted are cleared first. returns false when a backup exists and couldn't be
// deleted.
bool
delete_file_bak(const wstring& path)
{
	wstring bak_str = bak_file_path(path);

	DWORD attr = GetFileAttributes(bak_str.c_str());

	if (attr == INVALID_FILE_ATTRIBUTES)
		return true;

	if (attr & (FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN))
		SetFileAttributes(bak_str.c_str(), attr & ~(FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN));

	if (!DeleteFile(bak_str.c_str())) {
		DbgPrint(L"\tdelete_file_bak: unable to delete %s\n", bak_str.c_str());
		return false;
	}

	return true;
}

// write data to dst through a temporary file so an interrupted write can't
// leave a half-written dst behind. a read-only dst can be replaced.
// write_time, when given, becomes the write time of the new file.
static bool
write_file_atomic(const wstring& dst, const void *data, DWORD len, const FILETIME *write_time)
{
	// the temp name carries the process and thread id, so two threads or two
	// programs writing the same file at once can't interleave their writes
	// into one temp file
	wstring tmp_str = dst + L".tmp" + to_wstring(GetCurrentProcessId()) + L"_" + to_wstring(GetCurrentThreadId());

	DWORD tmp_attr = GetFileAttributes(tmp_str.c_str());

	if (tmp_attr != INVALID_FILE_ATTRIBUTES) {
		SetFileAttributes(tmp_str.c_str(), tmp_attr & ~(FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN));
	}

	DWORD dst_attr = GetFileAttributes(dst.c_str());

	bool had_dst = dst_attr != INVALID_FILE_ATTRIBUTES;

	if (had_dst && (dst_attr & (FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN))) {
		SetFileAttributes(dst.c_str(), dst_attr & ~(FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN));
	}

	bool ok = false;

	HANDLE hfile = ::CreateFile(tmp_str.c_str(), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);

	if (hfile != INVALID_HANDLE_VALUE) {

		DWORD nWritten = 0;

		ok = ::WriteFile(hfile, data, len, &nWritten, NULL) && nWritten == len;

		if (ok && write_time)
			ok = ::SetFileTime(hfile, NULL, NULL, write_time) != FALSE;

		::CloseHandle(hfile);
	}

	if (ok && !MoveFileEx(tmp_str.c_str(), dst.c_str(), MOVEFILE_REPLACE_EXISTING)) {
		DbgPrint(L"\twrite_file_atomic: unable to replace %s, lasterr = %u\n", dst.c_str(), GetLastError());
		ok = false;
	}

	if (!ok) {
		DeleteFile(tmp_str.c_str());
		if (had_dst)
			SetFileAttributes(dst.c_str(), dst_attr);
	}

	return ok;
}

// write a diriv .bak that holds the given IV followed by its crc32. an IV that
// has already been read and checked is passed in, so the diriv file isn't read
// again just to make the copy.
static bool
write_dir_iv_backup(const wstring& diriv_path, const unsigned char *iv)
{
	unsigned char buf[DIR_IV_BAK_LEN];

	memcpy(buf, iv, DIR_IV_LEN);

	DWORD crc = diriv_crc32(iv);

	memcpy(buf + DIR_IV_LEN, &crc, sizeof(crc));

	wstring bak_str = bak_file_path(diriv_path);

	if (!write_file_atomic(bak_str, buf, sizeof(buf), nullptr))
		return false;

	DWORD attr = GetFileAttributes(bak_str.c_str());

	if (attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_READONLY)) {
		SetFileAttributes(bak_str.c_str(), attr | FILE_ATTRIBUTE_READONLY);
	}

	return true;
}

// keep a .bak next to a diriv file. the copy is atomic, holds the IV followed
// by its crc32, and is left read-only like the diriv, so neither of the two
// gets modified by mistake.
bool
backup_dir_iv_file(const wstring& diriv_path)
{
	unsigned char iv[DIR_IV_LEN];
	FILETIME LastWriteTime{};

	if (!read_dir_iv_file(diriv_path, iv, LastWriteTime))
		return false;

	return write_dir_iv_backup(diriv_path, iv);
}

// the diriv file is normally read-only, so it gets replaced through a
// temporary file. only the IV is written back, the crc32 in the backup is not
// part of the diriv file. the backup's last write time is kept, so the diriv
// cache stays consistent with the restored file.
// the IV was already read and checked by the caller, so the backup file isn't
// read again here
static void
write_dir_iv_file(const wstring& path_str, const unsigned char *diriv, const FILETIME& write_time)
{
	if (!write_file_atomic(path_str, diriv, DIR_IV_LEN, &write_time)) {
		DbgPrint(L"\tget_diriv: unable to restore %s\n", path_str.c_str());
		return;
	}

	// make it read-only like create_dir_iv() does
	DWORD attr = GetFileAttributes(path_str.c_str());

	if (attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_READONLY)) {
		SetFileAttributes(path_str.c_str(), attr | FILE_ATTRIBUTE_READONLY);
	}

	DbgPrint(L"\tget_diriv: restored %s\n", path_str.c_str());
}

// called after a healthy diriv read. makes sure a .bak copy exists next to
// the diriv file, so a future read can recover from it if the original is
// ever lost or damaged. only runs when the diriv cache misses, i.e. the
// first time a directory is entered after mounting.
// skipped when the EnableDirIVBackups switch is off in the fs's config and
// when the fs is mounted read-only.
// bak and have_bak describe the backup read_dir_iv() has already read, so it
// isn't read again here. diriv_matches and bak_matches are how many names of
// the directory decrypt with each of the two IVs
static void
check_dir_iv_backup(CryptContext *con, const wstring& diriv_path, const unsigned char *diriv,
	const unsigned char *bak, bool have_bak, int diriv_matches, int bak_matches)
{
	// without a context there is no way to tell whether the fs wants backups
	if (!con || !con->GetConfig()->m_DirIVBackups || con->m_read_only)
		return;

	wstring bak_str = bak_file_path(diriv_path);

	if (have_bak) {

		// a current backup is already in place, nothing to do
		if (!memcmp(bak, diriv, DIR_IV_LEN))
			return;

		// the diriv in place decrypts more of the directory's names than the
		// backup does, so the diriv is the current one and the .bak is an old
		// copy left from before the directory was replaced. it is brought up
		// to date, otherwise a later loss of the diriv would hand the stale
		// IV back for the names that are there now. equal counts (e.g. both
		// zero in an empty directory) prove nothing and leave it alone
		if (diriv_matches > bak_matches) {
			if (!write_dir_iv_backup(diriv_path, diriv)) {
				DbgPrint(L"\tget_diriv: unable to refresh %s from %s\n", bak_str.c_str(), diriv_path.c_str());
			} else {
				DbgPrint(L"\tget_diriv: refreshed %s from %s\n", bak_str.c_str(), diriv_path.c_str());
			}
			return;
		}

		DbgPrint(L"\tget_diriv: %s differs from %s, keeping the backup\n", diriv_path.c_str(), bak_str.c_str());
		return;
	}

	// no usable backup yet, so make the first copy
	if (!write_dir_iv_backup(diriv_path, diriv)) {
		DbgPrint(L"\tget_diriv: unable to back up %s to %s\n", diriv_path.c_str(), bak_str.c_str());
	} else {
		DbgPrint(L"\tget_diriv: backed up %s to %s\n", diriv_path.c_str(), bak_str.c_str());
	}
}

// how many entries of the directory decrypt to a valid name under this IV.
// a diriv that differs from its backup is either the one the volume is using
// or a damaged copy, and the names in the directory tell the two apart: the
// IV that belongs to the directory decrypts every entry, while a wrong one
// only produces an occasional accidental hit, so the counts are compared
// instead of stopping at the first hit
static int
dir_iv_match_count(CryptContext *con, const wstring& dir_path, const unsigned char *dir_iv)
{
	if (!con || !con->GetConfig()->m_EMENames || con->GetConfig()->m_PlaintextNames)
		return 0;

	wstring dir_prefix = dir_path;

	if (dir_prefix.size() < 1 || dir_prefix[dir_prefix.size() - 1] != '\\')
		dir_prefix.push_back('\\');

	wstring find_spec = dir_prefix;

	find_spec.push_back('*');

	WIN32_FIND_DATAW fdata;

	HANDLE hfind = ::FindFirstFile(find_spec.c_str(), &fdata);

	if (hfind == INVALID_HANDLE_VALUE)
		return 0;

	int matched = 0;

	wstring storage;

	do {
		if (!wcscmp(fdata.cFileName, L".") || !wcscmp(fdata.cFileName, L".."))
			continue;

		// a long name is stored in a .name file next to it. that sidecar is
		// metadata, not an entry, so it is skipped here; the long name entry
		// itself is counted like every other name, decrypt_filename() reads
		// its .name file (or its .bak) already
		if (is_long_name_file(fdata.cFileName) || is_long_name_backup_file(fdata.cFileName))
			continue;

		if (decrypt_filename(con, dir_iv, dir_prefix.c_str(), fdata.cFileName, storage))
			matched++;

	} while (::FindNextFile(hfind, &fdata));

	::FindClose(hfind);

	return matched;
}

// take the IV from the .bak copy for this read and put the diriv file back in
// place. a read-only mount uses the backup for this session alone and leaves
// the diriv file as it is
static void
use_dir_iv_backup(CryptContext *con, const wstring& diriv_path, const unsigned char *bak,
	const FILETIME& bak_time, unsigned char *diriv, FILETIME& LastWriteTime, bool *restored)
{
	if (!con || !con->m_read_only)
		write_dir_iv_file(diriv_path, bak, bak_time);

	memcpy(diriv, bak, DIR_IV_LEN);
	LastWriteTime = bak_time;

	if (restored)
		*restored = true;
}

static bool
read_dir_iv(CryptContext *con, const TCHAR *path, unsigned char *diriv, FILETIME& LastWriteTime, bool *restored)
{
	wstring path_str;

	path_str.append(path);

	if (path_str[path_str.size() - 1] != '\\') {
		path_str.push_back('\\');
	}

	wstring diriv_path = path_str + DIR_IV_NAME;

	wstring bak_str = bak_file_path(diriv_path);

	unsigned char primary[DIR_IV_LEN];

	FILETIME primary_time{};

	if (read_dir_iv_file(diriv_path, primary, primary_time)) {

		unsigned char bak[DIR_IV_LEN]{};

		FILETIME bak_time{};

		// an existing backup is looked at even when EnableDirIVBackups is off:
		// that switch only controls making new backups
		const bool have_bak = con && read_dir_iv_backup_file(bak_str, bak, bak_time);

		int diriv_matches = 0;
		int bak_matches = 0;

		// a diriv that still reads as 16 bytes can have been damaged in place,
		// but a backup that differs from it can just as well be an old copy: a
		// replaced directory whose new diriv arrived before the new backup
		// would be given the old IV back this way, and the current names would
		// become unreadable. the crc only says the backup was written intact,
		// not that it belongs to this directory, so the entries in the
		// directory decide: the backup replaces the diriv in place only when it
		// decrypts more of their names than the diriv in place does, and the
		// backup is refreshed when the diriv in place wins
		if (have_bak && memcmp(bak, primary, DIR_IV_LEN) != 0) {

			diriv_matches = dir_iv_match_count(con, path_str, primary);
			bak_matches = dir_iv_match_count(con, path_str, bak);

			if (bak_matches > diriv_matches) {

				DbgPrint(L"\tget_diriv: %s differs from the backup, using the backup\n", diriv_path.c_str());

				use_dir_iv_backup(con, diriv_path, bak, bak_time, diriv, LastWriteTime, restored);
				return true;
			}
		}

		check_dir_iv_backup(con, diriv_path, primary, bak, have_bak, diriv_matches, bak_matches);
		memcpy(diriv, primary, DIR_IV_LEN);
		LastWriteTime = primary_time;
		return true;
	}

	// the diriv file is missing or damaged, fall back to the .bak copy next
	// to it and put the original back in place. this is a recovery, so the
	// EnableDirIVBackups switch does not apply: an existing .bak is used even
	// if backups were turned off after it was made
	unsigned char bak[DIR_IV_LEN];

	FILETIME bak_time{};

	if (read_dir_iv_backup_file(bak_str, bak, bak_time)) {
		use_dir_iv_backup(con, diriv_path, bak, bak_time, diriv, LastWriteTime, restored);
		return true;
	}

	return false;
}

#endif // _WIN32

bool
get_dir_iv(CryptContext *con, const WCHAR *path, unsigned char *diriv, bool *restored)
{

	if (restored)
		*restored = false;

	if (con && !con->GetConfig()->DirIV()) {
		memset(diriv, 0, DIR_IV_LEN);
		return true;
	}

	bool bret = true;

	try {

		if (con && con->GetConfig()->m_reverse) {
			throw(wstring(L"\tcalled for reverse fs"));
		}

		if (con->m_dir_iv_cache.lookup(path, diriv)) {
			return true;
		}

		FILETIME LastWritten;
		if (!read_dir_iv(con, path, diriv, LastWritten, restored))
			throw(wstring(L"read_dir_iv failed for") + path);
		if (!con->m_dir_iv_cache.store(path, diriv, LastWritten)) {
			throw(wstring(L"store_diriv failed for ") + path);
		}
	} catch (const wstring& mes) {
		DbgPrint(L"\tget_diriv %s\n", mes.c_str());
		bret = false;
	} catch (...) {
		bret = false;
	}

	return bret;
}

static bool
convert_fdata(CryptContext *con, BOOL isRoot, const BYTE *dir_iv, const WCHAR *path, WIN32_FIND_DATAW& fdata, string *actual_encrypted, wstring&  storage)
{

	if (!wcscmp(fdata.cFileName, L".") || !wcscmp(fdata.cFileName, L".."))
		return true;

	// the reverse config the volume was read from is shown as gocryptfs.conf,
	// whether that is the plain name or the .bak copy standing in for it
	bool isReverseConfig = isRoot && is_reverse_config_filename(con, fdata.cFileName);

	long long size = ((long long)fdata.nFileSizeHigh << 32) | fdata.nFileSizeLow;

	if (size > 0 && !(fdata.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && !isReverseConfig) {
		LARGE_INTEGER l;
		l.LowPart = fdata.nFileSizeLow;
		l.HighPart = fdata.nFileSizeHigh;
		if (con->GetConfig()->m_reverse) {
			if (!adjust_file_size_up(l, con->GetConfig()->GetCipherBlockOverhead()))
				return false;
		} else {
			if (!adjust_file_size_down(l, con->GetConfig()->GetCipherBlockOverhead()))
				return false;
		}
		fdata.nFileSizeHigh = l.HighPart;
		fdata.nFileSizeLow = l.LowPart;
	}

	

	if (wcscmp(fdata.cFileName, L".") && wcscmp(fdata.cFileName, L"..")) {
		storage.clear();
		const WCHAR *dname;
		
		if (isReverseConfig) {
			fdata.dwFileAttributes &= ~FILE_ATTRIBUTE_HIDDEN;
			dname = CONFIG_NAME;
		} else {
			if (con->GetConfig()->m_reverse) {
				dname = encrypt_filename(con, dir_iv, fdata.cFileName, storage, actual_encrypted);	
			} else {
				dname = decrypt_filename(con, dir_iv, path, fdata.cFileName, storage);
			}
		}

		if (!dname)
			return false;

		// wcscpy_s throws a weird exception if src is too long so check the length before calling it
		if (wcslen(dname) >= std::size(fdata.cFileName)) {
			return false;
		}
		if (wcscpy_s(fdata.cFileName, dname)) {
			return false;
		}
	}

	// short name - not really needed
	fdata.cAlternateFileName[0] = '\0';

	return true;
}

static bool is_interesting_name(BOOL isRoot, const WIN32_FIND_DATAW& fdata, CryptContext *con)
{
	bool reverse = con->GetConfig()->m_reverse;
	bool plaintext = con->GetConfig()->m_PlaintextNames;
	bool isconfig = !lstrcmpi(fdata.cFileName, CONFIG_NAME);
	bool isdirivbak = !lstrcmpi(fdata.cFileName, DIR_IV_NAME_BAK);

	if (isRoot && (!wcscmp(fdata.cFileName, L".") || !wcscmp(fdata.cFileName, L".."))) {
		return false;
	} else if (isRoot && is_config_file_name(con, fdata.cFileName)
		&& !(reverse && is_reverse_config_filename(con, fdata.cFileName))) {
		// the config file and its backups are not files of the volume. in
		// reverse mode the one the volume was read from is shown as
		// gocryptfs.conf, whether that is the file or the .bak standing in
		// for it during a session-only restore
		return false;
	} else if (!reverse && !plaintext && (!lstrcmpi(fdata.cFileName, DIR_IV_NAME) || isdirivbak)) {
		return false;
	} else if (!plaintext && !reverse && (is_long_name_file(fdata.cFileName) || is_long_name_backup_file(fdata.cFileName))) {
		return false;
	} else if (isRoot && reverse && plaintext && isconfig) {
		return false;
	} else {
		return true;
	}
}

#ifdef _WIN32
DWORD
find_files(CryptContext *con, const WCHAR *pt_path, const WCHAR *path, PCryptFillFindData fillData, void * dokan_cb, void * dokan_ctx)
{
	DWORD ret = 0;
	HANDLE hfind = INVALID_HANDLE_VALUE;

	bool reverse = con->GetConfig()->m_reverse;

	bool plaintext_names = con->GetConfig()->m_PlaintextNames;

	KeyDecryptor kdc(plaintext_names ? nullptr : &con->GetConfig()->m_keybuf_manager);

	list<wstring> files; // used only if case-insensitive

	try {

		wstring enc_path_search = path;

		WIN32_FIND_DATAW fdata, fdata_dot;

		if (enc_path_search[enc_path_search.size() - 1] != '\\')
			enc_path_search.push_back('\\');

		enc_path_search.push_back('*');

		hfind = FindFirstFile(&enc_path_search[0], &fdata);

		if (hfind == INVALID_HANDLE_VALUE)
			throw((int)GetLastError());

		BYTE dir_iv[DIR_IV_LEN];

		if (reverse) {
			if (!derive_path_iv(con, pt_path, dir_iv, TYPE_DIRIV)) {
				throw((int)ERROR_PATH_NOT_FOUND);
			}
		} else {
			if (!get_dir_iv(con, path, dir_iv)) {
				DWORD error = GetLastError();
				if (error == 0)
					error = ERROR_PATH_NOT_FOUND;
				throw((int)error);
			}
		}
	

		bool isRoot = !wcscmp(pt_path, L"\\");

		string actual_encrypted;

		wstring storage;

		storage.reserve(MAX_PATH);

		do {
			if (reverse && !wcscmp(fdata.cFileName, L".")) {
				fdata_dot = fdata;
			}
			if (!is_interesting_name(isRoot, fdata, con))
				continue;
			WIN32_FIND_DATAW fdata_orig = fdata;
			if (!convert_fdata(con, isRoot, dir_iv, path, fdata, &actual_encrypted, storage))
				continue;
			fillData(&fdata, &fdata_orig, dokan_cb, dokan_ctx);
			if (reverse && !plaintext_names && is_long_name(fdata.cFileName)) {
				wcscat_s(fdata.cFileName, MAX_PATH, LONGNAME_SUFFIX_W);
				fdata.dwFileAttributes = VirtualAttributesNameFile(fdata.dwFileAttributes);
				fdata.ftLastWriteTime = fdata.ftCreationTime;
				fdata.cAlternateFileName[0] = '\0';
				fdata.nFileSizeHigh = 0;
				fdata.nFileSizeLow = (DWORD)actual_encrypted.length();
				fdata_orig = fdata;
				fillData(&fdata, &fdata_orig, dokan_cb, dokan_ctx);
			}
			if (con->IsCaseInsensitive()) {
				files.push_back(fdata.cFileName);
			}
		} while (FindNextFile(hfind, &fdata));

		DWORD err = GetLastError();

		if (err != ERROR_NO_MORE_FILES)
			throw((int)err);

		if (reverse && !plaintext_names && con->GetConfig()->DirIV()) {
			fdata_dot.cAlternateFileName[0] = '\0';
			wcscpy_s(fdata_dot.cFileName, DIR_IV_NAME);
			fdata_dot.nFileSizeHigh = 0;
			fdata_dot.nFileSizeLow = DIR_IV_LEN;
			fdata_dot.ftLastWriteTime = fdata_dot.ftCreationTime;
			fdata_dot.dwFileAttributes = VirtualAttributesDirIv(fdata_dot.dwFileAttributes);
			WIN32_FIND_DATAW fdata_orig = fdata_dot;
			fillData(&fdata_dot, &fdata_orig, dokan_cb, dokan_ctx);
		}

		ret = 0;

	} catch (int error) {
		ret = (DWORD)error;
	} catch (...) {
		ret = ERROR_OUTOFMEMORY;
	}

	if (hfind != INVALID_HANDLE_VALUE)
		FindClose(hfind);

	if (ret == 0 && con->IsCaseInsensitive())
		con->m_case_cache.store(pt_path, files);

	return ret;
}
#endif // _WIN32


bool
read_virtual_file(CryptContext *con, LPCWSTR FileName, unsigned char *buf, DWORD buflen, LPDWORD pNread, LONGLONG offset)
{
	if (rt_is_dir_iv_file(con, FileName)) {
		wstring dirpath;
		if (!get_file_directory(FileName, dirpath))
			return false;
		BYTE dir_iv[DIR_IV_LEN];
		if (!derive_path_iv(con, &dirpath[0], dir_iv, TYPE_DIRIV))
			return false;
		LONGLONG count = min(DIR_IV_LEN - offset, buflen);
		if (count <= 0) {
			*pNread = 0;
			return true;
		}
		memcpy(buf, dir_iv + offset, static_cast<size_t>(count));
		*pNread = (DWORD)count;
		return true;
	} else if (rt_is_name_file(con, FileName)) {
		string actual_encrypted;
		if (!get_actual_encrypted(con, FileName, actual_encrypted))
			return false;
		LONGLONG count = min(actual_encrypted.length() - offset, buflen);
		if (count <= 0) {
			*pNread = 0;
			return true;
		}
		memcpy(buf, &actual_encrypted[0], static_cast<size_t>(count));
		*pNread = (DWORD)count;
		return true;
	} else {
		return false;
	}
}


#ifdef _WIN32
DWORD
get_file_information(CryptContext *con, function<LPCWSTR()> getEncPath, LPCWSTR inputPath, HANDLE handle, LPBY_HANDLE_FILE_INFORMATION pInfo)
{
	BOOL opened = FALSE;

	DWORD dwRet = 0;

	bool is_config = rt_is_config_file(con, inputPath);

	bool is_dir_iv = rt_is_dir_iv_file(con, inputPath);

	bool is_virtual = rt_is_virtual_file(con, inputPath);

	bool is_name_file = rt_is_name_file(con, inputPath);

	try {	


		if (!handle || (handle == INVALID_HANDLE_VALUE && !is_virtual)) {

			throw((int)ERROR_INVALID_PARAMETER);

		}

		if (is_dir_iv) {
			wstring dirpath;
			if (!get_file_directory(getEncPath(), dirpath))
				throw((int)ERROR_ACCESS_DENIED);

			HANDLE hDir = CreateFile(&dirpath[0], FILE_READ_ATTRIBUTES, 
							FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 
							NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
			if (hDir == INVALID_HANDLE_VALUE)
				throw((int)GetLastError());

			BOOL bResult = GetFileInformationByHandle(hDir, pInfo);

			if (!bResult) {
				DWORD lastErr = GetLastError();
				CloseHandle(hDir);
				throw((int)lastErr);
			}

			CloseHandle(hDir);

			pInfo->dwFileAttributes = VirtualAttributesDirIv(pInfo->dwFileAttributes);
			pInfo->ftLastWriteTime = pInfo->ftCreationTime;
			pInfo->nFileSizeHigh = 0;
			pInfo->nFileSizeLow = DIR_IV_LEN;
			pInfo->nNumberOfLinks = 1;

		} else if (is_name_file) {

			wstring enc_filename;

			remove_longname_suffix(inputPath, enc_filename);

			wstring decrypted_name;

			if (!decrypt_path(con, &enc_filename[0], decrypted_name))
				throw((int)ERROR_ACCESS_DENIED);

			HANDLE hFile = CreateFile(&decrypted_name[0], FILE_READ_ATTRIBUTES, 
							FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 
							NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
			if (hFile == INVALID_HANDLE_VALUE)
				throw((int)GetLastError());

			BOOL bResult = GetFileInformationByHandle(hFile, pInfo);

			if (!bResult) {
				DWORD lastErr = GetLastError();
				CloseHandle(hFile);
				throw((int)lastErr);
			}

			CloseHandle(hFile);

			string actual_encrypted;

			if (!get_actual_encrypted(con, &enc_filename[0], actual_encrypted))
				throw((int)ERROR_ACCESS_DENIED);

			pInfo->dwFileAttributes = VirtualAttributesNameFile(pInfo->dwFileAttributes);
			pInfo->ftLastWriteTime = pInfo->ftCreationTime;
			pInfo->nFileSizeHigh = 0;
			pInfo->nFileSizeLow = (DWORD)actual_encrypted.length();
			pInfo->nNumberOfLinks = 1;

		}  else if (!GetFileInformationByHandle(handle, pInfo)) {
			

			if (opened) {
				opened = FALSE;
				CloseHandle(handle);
			}

			// FileName is a root directory
			// in this case, FindFirstFile can't get directory information
			if (wcslen(getEncPath()) == 1) {
				
				pInfo->dwFileAttributes = GetFileAttributes(getEncPath());

			} else {
				WIN32_FIND_DATAW find;
				ZeroMemory(&find, sizeof(WIN32_FIND_DATAW));
				HANDLE findHandle = FindFirstFile(getEncPath(), &find);
				if (findHandle == INVALID_HANDLE_VALUE) {
					DWORD error = GetLastError();
					
					throw((int)error);
				}
				pInfo->dwFileAttributes = find.dwFileAttributes;
				pInfo->ftCreationTime = find.ftCreationTime;
				pInfo->ftLastAccessTime = find.ftLastAccessTime;
				pInfo->ftLastWriteTime = find.ftLastWriteTime;
				pInfo->nFileSizeHigh = find.nFileSizeHigh;
				pInfo->nFileSizeLow = find.nFileSizeLow;
				
				FindClose(findHandle);
			}
		} 

		if (!is_config && !is_virtual && !(pInfo->dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {

			LARGE_INTEGER l;
			l.LowPart = pInfo->nFileSizeLow;
			l.HighPart = pInfo->nFileSizeHigh;

			if (con->GetConfig()->m_reverse) {
				if (!adjust_file_size_up(l, con->GetConfig()->GetCipherBlockOverhead()))
					throw((int)ERROR_INVALID_PARAMETER);
			} else {
				if (!adjust_file_size_down(l, con->GetConfig()->GetCipherBlockOverhead()))
					throw((int)ERROR_INVALID_PARAMETER);
			}

			pInfo->nFileSizeLow = l.LowPart;
			pInfo->nFileSizeHigh = l.HighPart;
	
		}

		if (is_config)
			pInfo->dwFileAttributes &= ~FILE_ATTRIBUTE_HIDDEN;


	} catch (int err) {
		dwRet = (DWORD)err;
	} catch (...) {
		dwRet = ERROR_ACCESS_DENIED;
	}
	
	if (opened)
		CloseHandle(handle);

	if (dwRet)
		SetLastError(dwRet);

	return dwRet;
}
#endif // _WIN32


#ifdef _WIN32
bool
create_dir_iv(CryptContext *con, LPCWSTR path)
{

	if (con && !con->GetConfig()->DirIV())
		return true;

	DWORD error = 0;
	HANDLE hfile = INVALID_HANDLE_VALUE;

	try {

		unsigned char diriv[DIR_IV_LEN];

		if (!get_random_bytes(con, diriv, DIR_IV_LEN))
			throw ((int)(GetLastError() ? GetLastError() : ERROR_OUTOFMEMORY));

		wstring path_str = path;

		LPCWSTR encpath = &path_str[0];

		if (!encpath)
			throw((int)ERROR_OUTOFMEMORY);

		if (path_str[path_str.size() - 1] != '\\') {
			path_str.push_back('\\');
		}

		path_str.append(DIR_IV_NAME);

		hfile = CreateFile(&path_str[0], GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_NEW, 0, NULL);

		if (hfile == INVALID_HANDLE_VALUE)
			throw((int)ERROR_ACCESS_DENIED);

		DWORD nWritten = 0;
		if (!WriteFile(hfile, diriv, DIR_IV_LEN, &nWritten, NULL)) {
			throw((int)GetLastError());
		}

		if (nWritten != DIR_IV_LEN) {
			throw((int)ERROR_OUTOFMEMORY);
		}

		FILETIME LastWriteTime;

		if (!GetFileTime(hfile, NULL, NULL, &LastWriteTime)) {
			throw((int)GetLastError());
		}

		CloseHandle(hfile);
		hfile = INVALID_HANDLE_VALUE;

		// assume somebody will want to use it soon
		if (con)
			con->m_dir_iv_cache.store(path, diriv, LastWriteTime);

		DWORD attr = GetFileAttributesW(&path_str[0]);
		if (attr != INVALID_FILE_ATTRIBUTES) {
			attr |= FILE_ATTRIBUTE_READONLY;
			SetFileAttributes(&path_str[0], attr);
		}

		// keep a .bak copy, so a newly created diriv can be recovered too
		if (con && con->GetConfig()->m_DirIVBackups && !con->m_read_only) {
			if (!backup_dir_iv_file(path_str)) {
				DbgPrint(L"\tcreate_dir_iv: unable to back up %s\n", path_str.c_str());
				// a .bak left from an earlier diriv must not survive a failed
				// refresh: a later read would prefer it over the new diriv
				delete_file_bak(path_str);
			}
		}

	} catch (int err) {
		error = (DWORD)err;
	} catch (...) {
		error = ERROR_OUTOFMEMORY;
	}

	if (hfile != INVALID_HANDLE_VALUE)
		CloseHandle(hfile);

	return error == 0;
}

#endif // _WIN32

#ifdef _WIN32
bool
is_empty_directory(LPCWSTR path, BOOL bMustReallyBeEmpty, CryptContext *con)
{
	bool bret = true;

	WIN32_FIND_DATAW findData;

	HANDLE hFind = INVALID_HANDLE_VALUE;

	DWORD error = 0;

	try {

		wstring enc_path = path;

		const WCHAR *filePath = &enc_path[0];

		if (!filePath)
			throw((int)ERROR_FILE_NOT_FOUND);

		if (enc_path[enc_path.size() - 1] != '\\')
			enc_path.push_back('\\');

		enc_path.push_back('*');

		filePath = &enc_path[0];

		hFind = FindFirstFile(filePath, &findData);

		if (hFind == INVALID_HANDLE_VALUE) {
			error = GetLastError();
			throw((int)error);
		}

		vector<wstring> dummy;

		auto& deletable_files = con ? con->GetDeletableFiles() : dummy;

		auto can_be_deleted = [](const vector<wstring>& deletable_files, LPCWSTR fname) -> bool {
			auto count = deletable_files.size();
			for (size_t i = 0; i < count; i++) {
				if (lstrcmpi(deletable_files[i].c_str(), fname) == 0)
					return true;
			}
			return false;
		};

		while (hFind != INVALID_HANDLE_VALUE) {
			if (wcscmp(findData.cFileName, L"..") != 0 &&
				wcscmp(findData.cFileName, L".") != 0 &&
				(bMustReallyBeEmpty || !can_be_deleted(deletable_files, findData.cFileName))) {
				throw((int)ERROR_DIR_NOT_EMPTY);
			}
			if (!FindNextFile(hFind, &findData)) {
				break;
			}
		}
		error = GetLastError();

		if (error != ERROR_NO_MORE_FILES) {
			throw((int)error);
		}

	} catch (int err) {
		SetLastError((DWORD)err);
		bret = false;
	} 

	error = GetLastError();

	if (hFind != INVALID_HANDLE_VALUE && hFind != NULL)
		FindClose(hFind);

	if (error && !bret)
		SetLastError(error);

	return bret;

}

bool
can_delete_directory(LPCWSTR path, BOOL bMustReallyBeEmpty, CryptContext *con)
{
	return is_empty_directory(path, bMustReallyBeEmpty, con);
}

bool can_delete_file(LPCWSTR path)
{
	return true;
}

bool
delete_directory(CryptContext *con, LPCWSTR path)
{
	bool bret = true;

	try {

		wstring path_with_slash = path;	

		if (path_with_slash[path_with_slash.size() - 1] != '\\')
			path_with_slash.push_back('\\');

		vector<wstring> dummy;

		auto& files_to_delete = con ? con->GetDeletableFiles() : dummy;

		wstring file_to_delete;

		for (size_t i = 0; i < files_to_delete.size(); i++) {

			file_to_delete = path_with_slash + files_to_delete[i];

			DWORD attr = GetFileAttributes(file_to_delete.c_str());

			if (attr != INVALID_FILE_ATTRIBUTES) {

				if (attr & FILE_ATTRIBUTE_READONLY) {
					attr &= ~FILE_ATTRIBUTE_READONLY;
					if (!SetFileAttributes(file_to_delete.c_str(), attr)) {
						throw((int)GetLastError());
					}
				}

				if (!DeleteFile(file_to_delete.c_str())) {
					throw((int)GetLastError());
				}
			}
		}

		if (con->GetConfig()->DirIV()) {
			con->m_dir_iv_cache.remove(path);
		}

		if (!RemoveDirectory(path)) {
			throw((int)GetLastError());
		}

		if (!con->GetConfig()->m_PlaintextNames && con->GetConfig()->m_LongNames && is_long_name(path)) {
			wstring name_file = path;
			if (name_file[name_file.size()-1] == '\\') {
				name_file.erase(name_file.size() - 1);
			}
			name_file += LONGNAME_SUFFIX_W;

			if (PathFileExists(&name_file[0])) {
				if (!DeleteFile(&name_file[0])) {
					throw((int)GetLastError());
				}
			}

			name_file += L".bak";

			if (PathFileExists(&name_file[0])) {
				if (!DeleteFile(&name_file[0])) {
					throw((int)GetLastError());
				}
			}
		}

	} catch (int err) {
		if (err)
			SetLastError((DWORD)err);
		bret = false;
	} catch (...) {
		bret = false;
	}

	return bret;
}

bool delete_file(const CryptContext *con, const WCHAR *filename, bool cleanup_longname_file_only)
{
	if (!cleanup_longname_file_only && PathFileExists(filename)) {
		if (!DeleteFile(filename))
			return false;
	}

	if (!con->GetConfig()->m_PlaintextNames && con->GetConfig()->m_LongNames && is_long_name(filename)) {
	
		wstring path = filename;

		path += LONGNAME_SUFFIX_W;

		if (PathFileExists(&path[0]) && !DeleteFile(&path[0]))
			return false;

		// the backup copy of the .name file goes too
		path += L".bak";

		if (PathFileExists(&path[0]) && !DeleteFile(&path[0]))
			return false;

		return true;
	} else {
		return true;
	}

}
#endif // _WIN32


bool
get_dir_and_file_from_path(LPCWSTR path, wstring *dir, wstring *file)
{

	if (!wcscmp(path, L"\\")) {
		if (dir)
			*dir = L"\\";
		if (file)
			*file = L"";
		return true;
	}
	
	LPCWSTR pLastSlash = wcsrchr(path, '\\');

	if (!pLastSlash) {
		return false;
	}

	if (file) {
		*file = pLastSlash + 1;
	}

	if (dir) {
		if (pLastSlash != path) {
			*dir = path;
			dir->erase(pLastSlash - path);
		} else {
			*dir = L"\\";
		}
	}

	return true;
}


bool	  
get_file_stream(LPCWSTR filename, wstring *file, wstring *stream)
{

	LPCWSTR pStreamColon = wcschr(filename, ':');

	if (pStreamColon) { // have stream
		if (file) {
			*file = filename;
			file->erase(pStreamColon - filename);
		}
		if (stream)
			*stream = pStreamColon;
		return true;
	} else {
		if (file)
			*file = filename;
		if (stream)
			*stream = L"";
		return false;
	}
}

bool
remove_stream_type(LPCWSTR stream, wstring& stream_without_type, wstring& type)
{
	if (!stream || stream[0] != ':')
		return false;

	LPCWSTR pLastColon = wcsrchr(stream, ':');

	if (pLastColon == stream) {
		type = L"";
		stream_without_type = stream;
		return true;
	}

	stream_without_type = stream;

	stream_without_type.erase(pLastColon - stream);

	type = pLastColon;

	return true;
}

bool
convert_find_stream_data(CryptContext *con, LPCWSTR pt_path, LPCWSTR path, WIN32_FIND_STREAM_DATA& fdata)
{

	BYTE dir_iv[DIR_IV_LEN];

	bool plaintext_names = con->GetConfig()->m_PlaintextNames;

	bool reverse = con->GetConfig()->m_reverse;

	if (!plaintext_names && wcscmp(fdata.cStreamName, L"::$DATA")) {
		if (reverse) {
			wstring dirpath;
			if (!get_file_directory(pt_path, dirpath))
				return false;
			if (!derive_path_iv(con, dirpath.c_str(), dir_iv, TYPE_DIRIV))
				return false;

			wstring enc_stream;

			if (!encrypt_stream_name(con, dir_iv, fdata.cStreamName, enc_stream))
				return false;

			wcscpy_s(fdata.cStreamName, enc_stream.c_str());

		} else {
			wstring dirpath;
			if (!get_file_directory(path, dirpath))
				return false;
			if (!get_dir_iv(con, dirpath.c_str(), dir_iv))
				return false;

			wstring pt_stream;

			if (!decrypt_stream_name(con, dir_iv, fdata.cStreamName, pt_stream))
				return false;

			wcscpy_s(fdata.cStreamName, pt_stream.c_str());

		}

	}

	if (reverse) {
		if (!adjust_file_size_up(fdata.StreamSize, con->GetConfig()->GetCipherBlockOverhead()))
			return false;
	} else {
		if (!adjust_file_size_down(fdata.StreamSize, con->GetConfig()->GetCipherBlockOverhead()))
			return false;
	}

	return true;
}

#ifdef _WIN32
bool is_suitable_mountpoint(LPCWSTR path)
{
	if (!is_empty_directory(path, TRUE))
	{
		// is_empty_directory can return false if we have previously mounted the directory.
		// it seems be be transormed into a junction point or somethig and the usual means
		// of determining if it is empty fail.

		// However, we can check if it is a directory and if so then does file first file fail with
		// LastError = 3 (path not found) or 433 (no such device).  If that is the case, then we can proceed.

		if (!::PathIsDirectory(path))
			return false;

		wstring path_str = path;

		if (path_str[path_str.size() - 1] != '\\')
			path_str.push_back('\\');

		path_str.push_back('*');

		WIN32_FIND_DATA fd = {};

		auto h = FindFirstFile(path_str.c_str(), &fd);

		if (h != INVALID_HANDLE_VALUE) {			
			::FindClose(h);
			return false;
		}

		auto lastErr = ::GetLastError();
		
		if (lastErr != ERROR_PATH_NOT_FOUND && lastErr != ERROR_NO_SUCH_DEVICE) {						
			return false;
		}
	}
		
	WCHAR rpath[4];

	rpath[0] = *path;
	rpath[1] = ':';
	rpath[2] = '\\';
	rpath[3] = '\0';

	WCHAR fsnamebuf[256];

	if (!GetVolumeInformationW(rpath, NULL,
		0, NULL, NULL,
		NULL, fsnamebuf, sizeof(fsnamebuf) / sizeof(fsnamebuf[0]) - 1)) {
		DWORD error = GetLastError();
		DbgPrintAlways(L"get fs name error = %u\n", error);
		return false;
	}

	auto result = !lstrcmpi(fsnamebuf, L"NTFS");

	if (!result) {
		DbgPrintAlways(L"%S:%d\n", __FILE__, __LINE__);
	}
	return result;
}

bool is_mountpoint_a_dir(LPCWSTR mountpoint)
{
	if (!mountpoint)
		return false;

	return wcslen(mountpoint) > 2;
}

bool is_mountpoint_a_drive(LPCWSTR mountpoint)
{
	if (!mountpoint)
		return false;

	return !is_mountpoint_a_dir(mountpoint);
}

wstring prepare_basedir(const wchar_t *path)
{
	wstring basedir = path;

	// strip any trailing backslashes
	while (basedir.size() > 0 &&
		basedir[basedir.size() - 1] == '\\')
		basedir.erase(basedir.size() - 1);

	wstring holder = basedir;

	WCHAR drive[_MAX_DRIVE] = { 0 };
	WCHAR dir[_MAX_DIR];
	WCHAR fname[_MAX_FNAME];
	WCHAR ext[_MAX_EXT];

	const auto err = _wsplitpath_s(holder.c_str(), drive, dir, fname, ext);

	const bool unc = !err && wcslen(drive) == 0;

	// for UNC paths, need to eat all leading \ for them to work
	while (unc && holder.length() > 1 && holder[0] == '\\') {
		holder = holder.c_str() + 1;
	}

	basedir = !unc ?
		L"\\\\?\\" : L"\\\\?\\UNC\\"; // this prefix enables up to 32K long file paths on NTFS

	basedir += holder;

	return basedir;
}

#endif // __WIN32