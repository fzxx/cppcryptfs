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

#pragma once

#include <windows.h>
#include <vector>

#include "util/LockZeroBuffer.h"
#include "util/KeybufManager.h"
#include "util/KeyCache.h"
#include "crypt/cryptdefs.h"

#define MAX_CONFIG_FILE_SIZE (16*1024*1024) // 16MB

#define DEFAULT_VOLUME_SERIAL_NUMBER 0xb2a1d417

class CryptContext;

class CryptConfig
{
public:
	// why the last read() failed. only a damaged file may be replaced by
	// its .bak backup; unsupported or resource failures must not be
	// silently downgraded to an older config
	enum class ReadFailure { None, Damaged, Unsupported, Resource };

	int m_N;
	int m_R;
	int m_P;

	bool m_PlaintextNames;
	KeybufManager m_keybuf_manager;
private:
	LockZeroBuffer<unsigned char> *m_pKeyBuf;
	LockZeroBuffer<BYTE> *m_pGcmContentKey;
	LockZeroBuffer<BYTE> *m_pChaChaContentKey;
	bool m_DirIV;	
	unsigned long long scrypt_mem();
	// the config path read() looked at first (the reverse config name when
	// the path was detected automatically), so a .bak next to it is used
	wstring m_preferredConfigPath;
	// true only when read() could not open either of the two config names, so
	// a .bak next to the preferred (not opened) path may be tried during
	// recovery; when a config file did open, its own .bak is the only candidate
	bool m_preferredNotOpened;
	ReadFailure m_readFailure;
	// drop all state that comes from a config file, so read() can run again
	// on the same object after a damaged config was replaced
	void reset();
	// copy the current config file to <config>.bak. returns false when the copy
	// couldn't be made. the copy is kept read-only and never hidden so it can
	// always be found when looking for it
	bool copy_config_to_bak();
public:
	wstring m_configPath;
	// true when m_configPath is a .bak file that stands in for the primary for
	// this session only. the backup has to stay as it is, so the config file is
	// neither backed up nor rewritten while this is set
	bool m_sessionOnlyRestore;
	bool DirIV() { return m_DirIV; };
	bool m_EMENames;
	bool m_GCMIV128;
	bool m_LongNames;
	bool m_AESSIV;
	bool m_ChaChaPoly1305;
	bool m_Raw64;
	bool m_HKDF;
	bool m_DenyAccessToOthers;

	// per-filesystem backup switches stored in gocryptfs.conf.
	// m_ConfigBackups covers <config>.bak, m_DirIVBackups covers gocryptfs.diriv.bak
	// and m_LongNameBackups covers the gocryptfs.longname.*.name files
	bool m_ConfigBackups;
	bool m_DirIVBackups;
	bool m_LongNameBackups;

	bool m_reverse;

	int m_LongNameMax;

	int m_Version;
	wstring m_VolumeName;

	vector<unsigned char> m_encrypted_key_salt;
	vector<unsigned char> m_encrypted_key;


	wstring m_basedir;  // the real root of the fs

	DWORD m_serial; // windows volume serial number - derived from root diriv or from hash of root dir

	wstring m_mountpoint;

	const unsigned char *GetMasterKey() { return m_pKeyBuf ? m_pKeyBuf->m_buf : NULL; }
	DWORD GetMasterKeyLength() { return m_pKeyBuf ? m_pKeyBuf->m_len : 0; }
	const WCHAR *GetMountPoint() { return m_mountpoint.c_str(); }
	const WCHAR *GetBaseDir() { return m_basedir.c_str(); }
	bool InitGCMContentKey(const BYTE *key);

	const BYTE *GetGcmContentKey() { return m_HKDF ? m_pGcmContentKey->m_buf : GetMasterKey(); };

	// Returns the content key for file data blocks (XChaCha or AES-GCM).
	const BYTE *GetContentKeyForBlock() { return m_ChaChaPoly1305 ? GetChaChaContentKey() : GetGcmContentKey(); };

	// Content encryption layout parameters. XChaCha20-Poly1305 uses a 24-byte
	// IV, AES-GCM/SIV use a 16-byte IV.
	int GetContentIVLen() { return m_ChaChaPoly1305 ? CHACHA_BLOCK_IV_LEN : BLOCK_IV_LEN; }
	int GetCipherBlockOverhead() { return GetContentIVLen() + BLOCK_TAG_LEN; }
	int GetCipherBS() { return PLAIN_BS + GetCipherBlockOverhead(); }
	int GetContentMode() { return m_ChaChaPoly1305 ? AES_MODE_CHACHA : AES_MODE_GCM; }

	bool InitChaChaContentKey(const BYTE *key);
	const BYTE *GetChaChaContentKey() { return m_HKDF ? m_pChaChaContentKey->m_buf : GetMasterKey(); };

	CryptConfig();
	// recover_from_master_key is for cppcryptfsctl --recover, which replaces the
	// encrypted key with one made from the master key: a config whose encrypted
	// key has the wrong length can still be loaded there
	bool read(wstring& mes, const WCHAR *config_file_path = NULL, bool reverse = false, bool recover_from_master_key = false);
	bool encrypt_key(const wchar_t* password, const BYTE *masterkey, string& base64encryptedmastekey, string& scryptSalt, wstring& error_mes);	
	bool decrypt_key(LPCTSTR password);

	bool create(const WCHAR* path, const WCHAR* specified_config_path, const WCHAR* password, bool eme, bool plaintext, bool longfilenames,
		bool siv, bool chacha, bool reverse, int scryptN, const WCHAR* volume_name, bool disablestreams, int longnamemax, bool deterministicnames, bool configbackups, bool dirivbackups, bool longnamebackups, wstring& error_mes
	);

	bool check_config(wstring& mes);

	// write the config file back with a new encrypted key or a new volume
	// name. old_bak_left, when given, is set when the file was updated but a
	// .bak holding the previous contents is still next to it and could not be
	// refreshed or removed: it unlocks the master key with the old password
	bool write_updated_config_file(const char *base64key, const char *scryptSalt, int scryptn, bool *old_bak_left = nullptr);

	// copy the current config file to <config>.bak (best-effort). used after
	// the config file was updated and after a volume has been mounted. only
	// runs when EnableConfigBackups is on in the fs's config
	bool backup_config_file();

	// when the config file is missing or damaged, put the <config>.bak copy
	// back in its place so the volume can still be mounted, and load it into
	// this object. a backup is only used after it has been read, checked and
	// decrypted with password, so a stale or foreign backup can't replace a
	// working config. only a config file that is itself unreadable or damaged
	// is replaced: an unsupported format or a resource failure is refused here.
	// recovery itself does not depend on the switch, so an
	// existing .bak is still usable after the user turns backups off.
	// with read_only set, or for a reverse config, the backup is only used for
	// this session and the primary file is left untouched, so recovery also
	// works on genuinely read-only media
	// after_decrypt_failure is for a config file that reads fine and passes
	// check_config() but whose key the password does not decrypt: the encrypted
	// key or the salt may be damaged in place. then only a backup with the same
	// key material is accepted, so an old-password copy can't take over
	bool restore_config_from_bak(const WCHAR *password, bool reverse, bool read_only, wstring& error_mes, bool after_decrypt_failure = false);

	bool init_serial(CryptContext *con);

	DWORD m_fs_feature_disable_mask;

	WCHAR get_base_drive_letter();

	void CopyKeyParams(const CryptConfig& other) {
		m_N = other.m_N; m_R = other.m_R; m_P = other.m_P; m_HKDF = other.m_HKDF;
	}

	// disallow copying
	CryptConfig(CryptConfig const&) = delete;
	void operator=(CryptConfig const&) = delete;

	virtual ~CryptConfig();
};



