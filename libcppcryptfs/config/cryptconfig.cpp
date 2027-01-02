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

#include <iostream>
#include <fstream>

#include <openssl/evp.h>

#include "cryptconfig.h"
#include <assert.h>
#include <string.h>
#include <Shlwapi.h>

// min() and max() macros cause compiler warnings with rapidjson

#pragma push_macro("min")
#pragma push_macro("max")

#undef min
#undef max

#include "rapidjson/document.h"
#include "rapidjson/writer.h"
#include "rapidjson/stringbuffer.h"
#include "rapidjson/filewritestream.h"
#include "rapidjson/prettywriter.h"

#pragma pop_macro("min")
#pragma pop_macro("max")

#include <cstdio>

#include "util/util.h"
#include "crypt/cryptdefs.h"
#include "crypt/crypt.h"
#include "util/fileutil.h"
#include "util/LockZeroBuffer.h"
#include "filename/cryptfilename.h"
#include "../libcommonutil/commonutil.h"
#include "../cppcryptfs/resource.h"
#include "../cppcryptfs/ui/locutils.h"

CryptConfig::CryptConfig()
{
	m_pKeyBuf = NULL;
	m_pGcmContentKey = NULL;
	m_pChaChaContentKey = NULL;

	reset();
}

// drop everything that came from a config file, so read() can run again on
// this object after a damaged config has been replaced by its .bak backup
void CryptConfig::reset()
{
	// free key buffers from an earlier read. nothing has been encrypted with
	// them at this point, so the manager can forget them
	if (m_pKeyBuf) {
		if (!m_keybuf_manager.IsFinalized()) {
			m_keybuf_manager.UnregisterBuf(m_pKeyBuf);
			delete m_pKeyBuf;
		}
		m_pKeyBuf = NULL;
	}

	if (m_pGcmContentKey) {
		if (!m_keybuf_manager.IsFinalized()) {
			m_keybuf_manager.UnregisterBuf(m_pGcmContentKey);
			delete m_pGcmContentKey;
		}
		m_pGcmContentKey = NULL;
	}

	if (m_pChaChaContentKey) {
		if (!m_keybuf_manager.IsFinalized()) {
			m_keybuf_manager.UnregisterBuf(m_pChaChaContentKey);
			delete m_pChaChaContentKey;
		}
		m_pChaChaContentKey = NULL;
	}

	m_N = 0;
	m_R = 0;
	m_P = 0;

	m_PlaintextNames = false;
	m_DirIV = false;
	m_EMENames = false;
	m_GCMIV128 = false;
	m_LongNames = false;
	m_AESSIV = false;
	m_ChaChaPoly1305 = false;
	m_Raw64 = false;
	m_HKDF = false;
	m_reverse = false;
	m_LongNameMax = MAX_LONGNAMEMAX;

	m_Version = 0;

	m_serial = DEFAULT_VOLUME_SERIAL_NUMBER;

	m_fs_feature_disable_mask = 0;

	m_DenyAccessToOthers = false;

	m_ConfigBackups = false;
	m_DirIVBackups = false;
	m_LongNameBackups = false;

	m_VolumeName.clear();
	m_encrypted_key.clear();
	m_encrypted_key_salt.clear();

	m_configPath.clear();
	m_sessionOnlyRestore = false;
	m_preferredConfigPath.clear();
	m_preferredNotOpened = false;

	m_readFailure = ReadFailure::None;
}


CryptConfig::~CryptConfig()
{
	delete m_pKeyBuf;	
	delete m_pGcmContentKey;	
	delete m_pChaChaContentKey;	
}


bool
CryptConfig::read(wstring& mes, const WCHAR *config_file_path, bool reverse, bool recover_from_master_key)
{
	reset();

	// anything that prevents the config from being read counts as damage
	// unless a specific failure below says otherwise. only damage can be
	// repaired from a .bak backup
	m_readFailure = ReadFailure::Damaged;

	auto File = cppcryptfs::unique_ptr(static_cast<FILE*>(nullptr), fclose);
	FILE *fl = NULL;

	if (config_file_path) {

		// set this before trying to open so restore_config_from_bak()
		// knows where to look even if the config file can't be opened
		m_configPath = config_file_path;
		m_reverse = reverse;

		if (_wfopen_s(&fl, config_file_path, L"rb")) {
			mes = LocUtils::GetStringFromResources(IDS_FAILED_OPEN_CONF);
			return false;
		}
	} else {

		wstring config_path;

		if (m_basedir.size() < 1) {
			// nothing to look at, so there is no .bak next to it either
			m_readFailure = ReadFailure::Unsupported;
			mes = LocUtils::GetStringFromResources(IDS_NOT_CONF_DIR_EMPTY);
			return false;
		}

		config_path = m_basedir;

		if (config_path[config_path.size() - 1] != '\\')
			config_path.push_back('\\');

		wstring config_file = config_path + REVERSE_CONFIG_NAME;

		// remember the first choice, so a .bak next to the reverse config
		// is used even when the forward config name had to be tried instead.
		// m_preferredNotOpened is set only when neither config name could be
		// opened; a .bak next to the preferred path is a recovery candidate
		// in that case alone
		m_preferredConfigPath = config_file;

		m_configPath = config_file;

		if (_wfopen_s(&fl, &config_file[0], L"rb")) {
			config_file = config_path + CONFIG_NAME;
			m_configPath = config_file;
			if (_wfopen_s(&fl, &config_file[0], L"rb")) {
				m_preferredNotOpened = true;
				mes = LocUtils::GetStringFromResources(IDS_FAILED_OPEN_CONF);
				return false;
			}
			m_reverse = false;
		} else {
			m_reverse = true;
		}
	}

	File.reset(fl);

	if (fseek(fl, 0, SEEK_END)) {
		mes = LocUtils::GetStringFromResources(IDS_NOT_FOUND_END_CONF);
		return false;
	}

	long filesize = ftell(fl);

	if (filesize > MAX_CONFIG_FILE_SIZE) {
		// a config this large is not something an older .bak should replace
		m_readFailure = ReadFailure::Unsupported;
		mes = LocUtils::GetStringFromResources(IDS_CONF_TOO_BIG);
		return false;
	}

	if (filesize < 1) {
		mes = LocUtils::GetStringFromResources(IDS_CONF_EMPTY);
		return false;
	}

	if (fseek(fl, 0, SEEK_SET)) {
		mes = LocUtils::GetStringFromResources(IDS_NOT_FOUND_BEGINNING_CONF);
		return false;
	}

	auto buf_rsc = cppcryptfs::unique_rsc([](size_t n) { return static_cast<char*>(malloc(n)); }, free, filesize + 1);

	char* buf = buf_rsc.get();	

	if (!buf) {
		m_readFailure = ReadFailure::Resource;
		mes = LocUtils::GetStringFromResources(IDS_CANNOT_ALLOCATE_BUFFER_CONF);
		return false;
	}

	size_t len = fread(buf, 1, filesize, fl);

	if (len != static_cast<size_t>(filesize)) {
		mes = LocUtils::GetStringFromResources(IDS_RAED_ERR_CONF);
		return false;
	}

	buf[len] = '\0';

	rapidjson::Document d;

	d.Parse(buf);

	if (!d.IsObject()) {
		mes = LocUtils::GetStringFromResources(IDS_CONF_NOT_VALID_JSON);
		return false;
	}

	bool bret = true;

	try {

		// what this build can read at all is settled first: the format version
		// and the feature flags decide whether the file is one a .bak may
		// replace. reading them before the fields they describe keeps a field
		// error (e.g. a missing Salt) from passing for damage and letting an
		// older config take over a file this build just doesn't understand
		if (!d.HasMember("Version") || !d["Version"].IsInt()) {
			mes = LocUtils::GetStringFromResources(IDS_INVALID_VERSION_IN_CONF);
			throw (-1);
		}

		m_Version = d["Version"].GetInt();

		if (m_Version != 2) {
			// this build only handles version 2. anything else is not damage a
			// .bak may repair
			m_readFailure = ReadFailure::Unsupported;
		}

		bool hasLongNameMaxFlag = false;

		if (d.HasMember("FeatureFlags") && !d["FeatureFlags"].IsNull() && d["FeatureFlags"].IsArray()) {

			rapidjson::Value& flags = d["FeatureFlags"];

			for (rapidjson::Value::ConstValueIterator itr = flags.Begin(); itr != flags.End(); ++itr) {
				if (itr->IsString()) {
					if (!strcmp(itr->GetString(), "PlaintextNames")) {
						m_PlaintextNames = true;
					} else if (!strcmp(itr->GetString(), "DirIV")) {
						m_DirIV = true;
					} else if (!strcmp(itr->GetString(), "EMENames")) {
						m_EMENames = true;
					} else if (!strcmp(itr->GetString(), "GCMIV128")) {
						m_GCMIV128 = true;
					} else if (!strcmp(itr->GetString(), "LongNames")) {
						m_LongNames = true;
					} else if (!strcmp(itr->GetString(), "LongNameMax")) {
						hasLongNameMaxFlag = true;
					} else if (!strcmp(itr->GetString(), "AESSIV")) {
						m_AESSIV = true;
					} else if (!strcmp(itr->GetString(), "Raw64")) {
						m_Raw64 = true;
					} else if (!strcmp(itr->GetString(), "HKDF")) {
						m_HKDF = true;
					} else if (!strcmp(itr->GetString(), "XChaCha20Poly1305")) {
						m_ChaChaPoly1305 = true;
					} else {
						// Unknown feature flags are fatal: the volume's data layout
						// may use an algorithm cppcryptfs does not implement, and
						// mounting anyway could silently misread data. an older
						// backup must not take over here, so this is not damage
						m_readFailure = ReadFailure::Unsupported;
						wstring wflag;
						if (utf8_to_unicode(itr->GetString(), wflag)) {
							wchar_t buf[1024];
							_snwprintf_s(buf, _countof(buf), _TRUNCATE, LocUtils::GetStringFromResources(IDS_UNKNOWN_FEATURE_FLAG).c_str(), wflag.c_str());

							// report it through the error message shown on failed mount
							if (!mes.empty())
								mes += L" ";
							mes += buf;
						} else {
							if (!mes.empty())
								mes += L" ";
							mes += LocUtils::GetStringFromResources(IDS_UNABLE_CONVERT_UNKNOWN_FLAG);
						}
						throw(-1);
					}
				}
			}
		}

		if (hasLongNameMaxFlag) {
			if (d.HasMember("LongNameMax") && !d["LongNameMax"].IsNull() && d["LongNameMax"].IsInt()) {
				rapidjson::Value& lnm_val = d["LongNameMax"];
				auto lnm = lnm_val.GetInt();
				try {						
					if (lnm < MIN_LONGNAMEMAX || lnm > MAX_LONGNAMEMAX) {
						throw(std::invalid_argument("LongNameMax out of range"));
					}
					m_LongNameMax = lnm;
				} catch (std::invalid_argument&) {
					m_readFailure = ReadFailure::Unsupported;
					mes = LocUtils::GetStringFromResources(IDS_INVALID_LONGNAMEMAX);
					throw(-1);
				}
			} else {
				m_readFailure = ReadFailure::Unsupported;
				mes = LocUtils::GetStringFromResources(IDS_NO_VALUE_LONGNAMEMAX);
				throw(-1);
			}
		}

		if (!d.HasMember("EncryptedKey") || !d["EncryptedKey"].IsString()) {
			mes = LocUtils::GetStringFromResources(IDS_KEY_MISSING_IN_CONF);
			throw (-1);
		}

		rapidjson::Value& v = d["EncryptedKey"];

		if (!base64_decode(v.GetString(), m_encrypted_key, false, true)) {
			mes = LocUtils::GetStringFromResources(IDS_FAILED_BASE64_DECODE_KEY);
			throw (-1);
		}

		if (!d.HasMember("ScryptObject") || !d["ScryptObject"].IsObject()) {
			mes = LocUtils::GetStringFromResources(IDS_SCRYPTOBJECT_MISSING_IN_CONF);
			throw (-1);
		}

		rapidjson::Value& scryptobject = d["ScryptObject"];

		// GetString() is only valid on a string, so a missing or non-string
		// Salt has to be rejected here and not read
		if (!scryptobject.HasMember("Salt") || !scryptobject["Salt"].IsString()) {
			mes = LocUtils::GetStringFromResources(IDS_INVALID_SCRYPTOBJECT);
			throw (-1);
		}

		if (!base64_decode(scryptobject["Salt"].GetString(), m_encrypted_key_salt, false, true)) {
			mes = LocUtils::GetStringFromResources(IDS_FAILED_BASE64_DECODE_SALT);
			throw (-1);
		}

		const char *sstuff[] = { "N", "R", "P", "KeyLen" };

		int i;

		for (i = 0; i < sizeof(sstuff) / sizeof(sstuff[0]); i++) {
			// rapidjson's operator[] asserts in a debug build when the member
			// does not exist, so check first: a config missing one of these
			// numbers has to be reported as damaged, not crash the process
			if (!scryptobject.HasMember(sstuff[i]) || !scryptobject[sstuff[i]].IsInt()) {
				mes = LocUtils::GetStringFromResources(IDS_INVALID_SCRYPTOBJECT);
				throw (-1);
			}
		}

		m_N = scryptobject["N"].GetInt();
		m_R = scryptobject["R"].GetInt();
		m_P = scryptobject["P"].GetInt();
		int keyLen = scryptobject["KeyLen"].GetInt();

		// scrypt needs N > 1 and a power of two, and R, P > 0. a damaged value
		// would otherwise fail later during key derivation, where a .bak
		// restore is no longer attempted
		if (m_N < 2 || (m_N & (m_N - 1)) != 0 || m_R < 1 || m_P < 1) {
			mes = LocUtils::GetStringFromResources(IDS_INVALID_SCRYPTOBJECT);
			throw(-1);
		}

		if (keyLen != 32) {
			m_readFailure = ReadFailure::Unsupported;
			mes = LocUtils::GetStringFromResources(IDS_INVALID_KEYLEN);
			throw(-1);
		}

		m_pKeyBuf = new LockZeroBuffer<unsigned char>(keyLen, false);

		if (!m_pKeyBuf->IsLocked()) {
			m_readFailure = ReadFailure::Resource;
			mes = LocUtils::GetStringFromResources(IDS_FAILED_LOCK_BUFFER_READ_CONF);
			throw(-1);
		}

		m_keybuf_manager.RegisterBuf(m_pKeyBuf);

		if (d.HasMember("VolumeName") && !d["VolumeName"].IsNull() && d["VolumeName"].IsString()) {
			rapidjson::Value& volume_name = d["VolumeName"];
			string utf8name;
			utf8name = volume_name.GetString();
			wstring storage;
			const WCHAR *vname = utf8_to_unicode(&utf8name[0], storage);
			if (vname)
				m_VolumeName = vname;
		}

		if (d.HasMember("FsFeatureDisableMask") && !d["FsFeatureDisableMask"].IsNull() && d["FsFeatureDisableMask"].IsString()) {
			rapidjson::Value& fs_val = d["FsFeatureDisableMask"];
			string fs_str = fs_val.GetString();
			try {
				m_fs_feature_disable_mask = stoul(fs_str, nullptr, 16);
			} catch (std::exception&) {
				mes = LocUtils::GetStringFromResources(IDS_INVALID_FSFEATUREDISABLEMASK);
				throw(-1);
			}
		}

		// per-filesystem backup switches. an absent or non-boolean value
		// leaves the default (off) set by reset()
		if (d.HasMember("EnableConfigBackups") && d["EnableConfigBackups"].IsBool()) {
			m_ConfigBackups = d["EnableConfigBackups"].GetBool();
		}

		if (d.HasMember("EnableDirIVBackups") && d["EnableDirIVBackups"].IsBool()) {
			m_DirIVBackups = d["EnableDirIVBackups"].GetBool();
		}

		if (d.HasMember("EnableLongNameBackups") && d["EnableLongNameBackups"].IsBool()) {
			m_LongNameBackups = d["EnableLongNameBackups"].GetBool();
		}

		// the encrypted key holds IV + master key + auth tag, with the IV
		// length following the HKDF flag. a truncated, padded or mismatched
		// value here is structural damage, so reject it now instead of
		// reporting an incorrect password later and skipping the .bak restore.
		// cppcryptfsctl --recover replaces the encrypted key with one made from
		// the master key, so it has to load the damaged value it replaces
		const size_t expected_key_len = DEFAULT_KEY_LEN
			+ (m_HKDF ? HKDF_MASTER_IV_LEN : ORIG_MASTER_IV_LEN) + BLOCK_TAG_LEN;

		if (!recover_from_master_key && m_encrypted_key.size() != expected_key_len) {
			mes = LocUtils::GetStringFromResources(IDS_KEY_MISSING_IN_CONF);
			throw (-1);
		}

		
	} catch (...) {
		bret = false;
	}

	// a successful parse only clears the initial "damaged" assumption. a config
	// that was already classified as unsupported (e.g. another format version)
	// keeps that classification
	if (bret && m_readFailure == ReadFailure::Damaged)
		m_readFailure = ReadFailure::None;

	return bret;
}

bool CryptConfig::init_serial(CryptContext *con)
{
	BYTE diriv[DIR_IV_LEN];

	this->m_serial = 0;

	if (!m_reverse && this->DirIV() && get_dir_iv(con, &this->m_basedir[0], diriv)) {

		this->m_serial = *(DWORD*)diriv;

	}

	if (!this->m_serial) {

		wstring str = L"XjyG7KDokdqpxtjUh6oCVJ92FmPFJ1Fg"; // salt

		str += this->m_basedir;

		BYTE sum[32];

		string utf8;

		if (unicode_to_utf8(&str[0], utf8)) {

			if (sha256(utf8, sum))
				this->m_serial = *(DWORD*)sum;
		}
	}

	if (!this->m_serial) // ultimate fall-back
		this->m_serial = DEFAULT_VOLUME_SERIAL_NUMBER;

	return true;
}

// copy the current config file to <config>.bak. returns false when the copy
// couldn't be made. the copy is kept read-only and never hidden so it can
// always be found when looking for it
bool CryptConfig::copy_config_to_bak()
{
	// runs after a good mount and after the config file was written, so a
	// failure here must not reach the caller as an exception
	try {

		if (m_configPath.size() < 1)
			return false;

		wstring bak_path = bak_file_path(m_configPath);

		DWORD dwAttr = GetFileAttributes(m_configPath.c_str());

		if (dwAttr == INVALID_FILE_ATTRIBUTES)
			return false;

		// a .bak with the same contents is already in place, nothing to do
		if (GetFileAttributes(bak_path.c_str()) != INVALID_FILE_ATTRIBUTES
			&& files_are_identical(m_configPath, bak_path))
			return true;

		// the copy goes through a temporary file, so an interrupted copy can't
		// leave a half-written .bak
		if (!copy_file_to_bak(m_configPath))
			return false;

		SetFileAttributes(bak_path.c_str(), (dwAttr | FILE_ATTRIBUTE_READONLY) & ~FILE_ATTRIBUTE_HIDDEN);

		return true;

	} catch (...) {
		return false;
	}
}

// copy the current config file to <config>.bak. best-effort -- returns false
// if the copy couldn't be made. the .bak is kept read-only and never hidden
// so it can always be found when looking for it.
// only runs when the EnableConfigBackups switch is on in this fs's config.
bool CryptConfig::backup_config_file()
{
	if (!m_ConfigBackups)
		return false;

	// after a session-only restore the config in use is the backup itself,
	// which must not become a .bak of its own copy
	if (m_sessionOnlyRestore)
		return false;

	return copy_config_to_bak();
}

// put a .bak copy of the config file back in place and load it into this
// object. called when the config file itself can't be read or is damaged. a
// backup is only used after it has been read, checked and decrypted with
// password, so a stale or foreign backup can't take the place of a working
// config. returns false if no usable backup was found.
bool CryptConfig::restore_config_from_bak(const WCHAR *password, bool reverse, bool read_only, wstring& error_mes, bool after_decrypt_failure)
{
	if (!password)
		return false;

	// only a damaged or semantically invalid config may be replaced. an
	// unsupported or resource failure must not be downgraded to an older file
	if (m_readFailure == ReadFailure::Unsupported || m_readFailure == ReadFailure::Resource)
		return false;

	// try the path read() wanted first (the reverse config when the name was
	// detected automatically), then the path it actually looked at. the
	// preferred path only matters when read() could not open either config
	// file; when a config file did open, its own .bak is the only candidate,
	// so a leftover backup of the other config name can't be restored instead.
	// the source of the backup decides the mode: a .bak next to the reverse
	// config is a reverse config even if the caller asked for reverse and
	// read() fell back to the forward one
	struct bak_candidate {
		wstring config_path;
		bool reverse;
	};

	bak_candidate candidates[2];

	int count = 0;

	const bool detected = m_preferredConfigPath.size() > 0;

	if (m_readFailure == ReadFailure::Damaged && m_preferredNotOpened && detected
		&& m_preferredConfigPath != m_configPath)
		candidates[count++] = { m_preferredConfigPath, true };

	if (m_configPath.size() > 0)
		candidates[count++] = { m_configPath, detected ? m_configPath == m_preferredConfigPath : reverse };

	for (int i = 0; i < count; i++) {

		const wstring& config_path = candidates[i].config_path;

		const bool candidate_reverse = candidates[i].reverse;

		wstring bak_path = bak_file_path(config_path);

		if (GetFileAttributes(bak_path.c_str()) == INVALID_FILE_ATTRIBUTES)
			continue; // there is no backup to restore from

		// verify the backup before it is allowed to replace anything: it has
		// to parse, pass the semantic checks and decrypt with this password
		CryptConfig candidate;
		wstring candidate_mes;

		if (!candidate.read(candidate_mes, bak_path.c_str(), candidate_reverse)) {
			DbgPrint(L"restore_config_from_bak: %s did not pass validation\n", bak_path.c_str());
			continue;
		}

		if (after_decrypt_failure) {

			const bool same_salt = candidate.m_encrypted_key_salt == m_encrypted_key_salt;
			const bool same_key = candidate.m_encrypted_key == m_encrypted_key;

			if (!same_salt && !same_key) {
				// a password change writes a new scrypt salt and a new
				// encrypted key together, so a backup that matches the config
				// file in neither of the two is an old-password copy and must
				// not bring the old password back
				DbgPrint(L"restore_config_from_bak: %s uses different key material, not the damaged twin\n", bak_path.c_str());
				continue;
			}

			if (same_salt && same_key && candidate.m_N == m_N && candidate.m_R == m_R && candidate.m_P == m_P) {
				// the key material and the scrypt parameters are identical, so
				// the backup can only fail to decrypt the same way the config
				// file did (e.g. a wrong password) and there is nothing to gain
				DbgPrint(L"restore_config_from_bak: %s has the same key material as the config file\n", bak_path.c_str());
				continue;
			}
		}

		if (!candidate.check_config(candidate_mes) || !candidate.decrypt_key(password)) {
			DbgPrint(L"restore_config_from_bak: %s did not pass validation\n", bak_path.c_str());
			continue;
		}

		// a read-only mount, and a reverse mount, use the backup for this
		// session but leave the primary config file alone
		bool session_only = read_only || candidate_reverse;

		if (!session_only) {

			if (restore_file_from_bak(config_path)) {

				// read-only like create() makes it. a reverse config is never
				// written back (session_only is set for it), so this is always
				// a forward config and stays visible like the original
				SetFileAttributes(config_path.c_str(), FILE_ATTRIBUTE_READONLY);
			} else {
				// the primary file can't be written, e.g. read-only media. the
				// validated backup still lets this session mount
				DbgPrint(L"restore_config_from_bak: unable to restore %s from %s, using the backup for this session\n", config_path.c_str(), bak_path.c_str());
				session_only = true;
			}
		}

		// load the validated backup into this object, so the caller doesn't
		// have to read the primary file again; with session_only that file is
		// still missing or damaged
		const wstring& load_path = session_only ? bak_path : config_path;

		wstring load_mes;

		if (!read(load_mes, load_path.c_str(), candidate_reverse)) {
			DbgPrint(L"restore_config_from_bak: unable to load %s\n", load_path.c_str());
			continue;
		}

		// read() has cleared the flag, so set it again. with session_only the
		// config in use is the .bak file, which must not be backed up or
		// rewritten as if it were the config file
		m_sessionOnlyRestore = session_only;

		DbgPrint(L"restore_config_from_bak: %s %s\n", session_only ? L"using" : L"restored", load_path.c_str());

		return true;
	}

	error_mes = LocUtils::GetStringFromResources(IDS_CONFIG_BAK_UNUSABLE);

	return false;
}

bool CryptConfig::write_updated_config_file(const char *base64key, const char *scryptSalt, int scryptn, bool *old_bak_left)
{
	bool bret = true;
	
	try {
		
		wstring vol = m_VolumeName;

		string volume_name_utf8_enc;

		// if we're recovering a filesystem then base64key isn't null, and we can't decrypt the volume name.
		// so ignore the volume name.
		if (!base64key) {
			if (vol.size() > 0) {
				if (vol.size() > MAX_VOLUME_NAME_LENGTH)
					vol.erase(MAX_VOLUME_NAME_LENGTH, wstring::npos);
				if (!encrypt_string_gcm(vol, GetGcmContentKey(), volume_name_utf8_enc)) {
					throw(-1);
				}
			}
		}

		if (m_configPath.size() < 1)
			throw(-1);

		// the config restored for this session is the backup itself, and the
		// backup must stay as it is, so it is never rewritten in its place
		if (m_sessionOnlyRestore)
			throw(-1);

		wstring config_path = m_configPath;

		const WCHAR *path = &config_path[0];

		auto File = cppcryptfs::unique_ptr<FILE>(_wfopen_s, fclose, path, L"rb");
		auto fl = File.get();

		if (!fl)
			throw(-1);

		if (fseek(fl, 0, SEEK_END))
			throw(-1);

		long filesize = ftell(fl);

		if (filesize < 0)
			throw(-1);

		if (filesize > MAX_CONFIG_FILE_SIZE)
			throw(-1);

		if (fseek(fl, 0, SEEK_SET))
			throw(-1);

		std::vector<char> buf(filesize+1);

		size_t len = fread(&buf[0], 1, filesize, fl);

		File.reset();

		if (len != static_cast<size_t>(filesize))
			throw(-1);

		buf[len] = '\0';

		rapidjson::Document d;

		d.Parse(&buf[0]);

		if (scryptn != 0) {
			if (d.HasMember("ScryptObject")) {
				rapidjson::Value& scryptobject = d["ScryptObject"];
				if (scryptobject.HasMember("N")) {
					scryptobject["N"] = 1LL << scryptn;
				} else {
					throw(-1);
				}
			}
		}

		if (base64key) {
			// if we're recovering a filesystem then base64key isn't null, and we can't decrypt the volume name.
			// so ignore the volume name.
			if (d.HasMember("VolumeName")) {
				d.EraseMember("VolumeName");
			}
			rapidjson::Value enckey(base64key, d.GetAllocator());
			if (d.HasMember("EncryptedKey")) {
				d["EncryptedKey"] = enckey;
			} else {
				throw(-1);
			}
			if (d.HasMember("ScryptObject")) {
				rapidjson::Value& scryptobject = d["ScryptObject"];
				if (scryptobject.HasMember("Salt")) {
					rapidjson::Value salt(scryptSalt, d.GetAllocator());
					scryptobject["Salt"] = salt;
				} else {
					throw(-1);
				}
			} else {
				throw(-1);
			}
		} else {
			rapidjson::Value vname(volume_name_utf8_enc.c_str(), d.GetAllocator());

			if (d.HasMember("VolumeName")) {
				d["VolumeName"] = vname;
			} else {
				d.AddMember("VolumeName", vname, d.GetAllocator());
			}
		}
		wstring tmp_path = config_path;
		tmp_path += L".tmp";

		auto fl1 = cppcryptfs::unique_ptr<FILE>(_wfopen_s, fclose, tmp_path.c_str(), L"wb");
		if (!fl1)
			throw (-1);
		const size_t writeBuffer_len = 128 * 1024;
		std::vector<char> writeBuffer(writeBuffer_len);
		rapidjson::FileWriteStream os(fl1.get(), &writeBuffer[0], writeBuffer_len);
		rapidjson::PrettyWriter<rapidjson::FileWriteStream> writer(os);
		d.Accept(writer);
		
		CryptConfig test_cfg;

		fl1.reset();

		auto deleteFile = cppcryptfs::unique_rsc([](auto s){return s;}, DeleteFile,tmp_path.c_str() ) ;

		try {
			wstring config_err_mes;
			if (!test_cfg.read(config_err_mes, tmp_path.c_str())) {
				throw(-1);
			}
			if (!test_cfg.check_config(config_err_mes)) {
				throw(-1);
			}
			if (!base64key && (m_encrypted_key != test_cfg.m_encrypted_key ||
				m_encrypted_key_salt != test_cfg.m_encrypted_key_salt ||
				m_N != test_cfg.m_N || m_R != test_cfg.m_R || m_P != test_cfg.m_P)) {
				throw(-1);
			}
		} catch (...) {
			throw (-1);
		}

		DWORD dwAttr = GetFileAttributes(config_path.c_str());

		if (dwAttr == INVALID_FILE_ATTRIBUTES) {
			throw (-1);
		}

		bool bWasReadOnly = false;

		if (dwAttr & FILE_ATTRIBUTE_READONLY) {

			bWasReadOnly = true;

			dwAttr &= ~FILE_ATTRIBUTE_READONLY;

			if (!SetFileAttributes(&config_path[0], dwAttr)) {
				throw (-1);
			}
		}

		if (!MoveFileEx(&tmp_path[0], &config_path[0], MOVEFILE_REPLACE_EXISTING)) {
			throw (-1);
		}

		deleteFile.release();

		if (bWasReadOnly) {
			dwAttr = GetFileAttributes(&config_path[0]);

			if (dwAttr == INVALID_FILE_ATTRIBUTES) {
				throw (-1);
			}

			if (!(dwAttr & FILE_ATTRIBUTE_READONLY)) {
				dwAttr |= FILE_ATTRIBUTE_READONLY;

				if (!SetFileAttributes(&config_path[0], dwAttr)) {
					throw (-1);
				}
			}
		}

		// the config file now holds the new key material, so a .bak made from
		// the previous contents must not stay: it still unlocks the master key
		// with the old password. the copy is refreshed here even when
		// EnableConfigBackups is off, because the switch only decides whether a
		// backup is made, not whether an old one may keep the old password. a
		// reverse config is never written by a mount, so this is the only time
		// its .bak can be brought up to date
		wstring bak_path = bak_file_path(config_path);

		const bool have_bak = GetFileAttributes(bak_path.c_str()) != INVALID_FILE_ATTRIBUTES;

		if (have_bak || m_ConfigBackups) {

			if (!copy_config_to_bak()) {
				// the copy couldn't be refreshed, so the old-password copy is
				// removed instead. one that can't be removed either is reported
				// to the caller: the password has changed, but the .bak still
				// opens with the old one
				if (have_bak && !delete_file_bak(config_path) && old_bak_left)
					*old_bak_left = true;
			}
		}
	} catch (...) {
		bret = false;
	}

	return bret;
}

WCHAR CryptConfig::get_base_drive_letter()
{
	const WCHAR *p = &this->m_basedir[0];

	while (*p && *p != ':')
		p++;

	if (p > &this->m_basedir[0] && *p == ':') {
		return *(p - 1);
	}
	else {
		return 0;
	}
}

bool CryptConfig::check_config(wstring& mes)
{
	mes = L"";

	// join the individual problems with a newline so the message box stays
	// readable when more than one check fails
	auto append = [&mes](const wstring& str) {
		if (!mes.empty())
			mes += L"\n";
		mes += str;
	};

	if (m_Version != 2)
		append(LocUtils::GetStringFromResources(IDS_ONLY_VERSION_2_SUPPORT));

	if (!m_EMENames && !m_PlaintextNames)
		append(LocUtils::GetStringFromResources(IDS_EMENAMES_REQUIRED));

	if (!m_GCMIV128 && !m_ChaChaPoly1305) 
		append(LocUtils::GetStringFromResources(IDS_GCMIV128_NOT_SPECIFIED));

	if (m_ChaChaPoly1305 && !m_HKDF)
		append(LocUtils::GetStringFromResources(IDS_CHACHA_REQUIRES_HKDF));

	if (m_ChaChaPoly1305 && m_AESSIV)
		append(LocUtils::GetStringFromResources(IDS_CHACHA_AESSIV_CONFLICT));

	if (m_ChaChaPoly1305 && m_GCMIV128)
		append(LocUtils::GetStringFromResources(IDS_CHACHA_GCMIV128_CONFLICT));

	if (m_reverse && !m_AESSIV)
		append(LocUtils::GetStringFromResources(IDS_REVERSE_MODE_WITHOUT_AESSIV));
		
	return mes.size() == 0;
}

bool CryptConfig::decrypt_key(LPCTSTR password)
{

	bool bret = true;

	shared_ptr<EVP_CIPHER_CTX> context = nullptr;

	try {
		if (m_encrypted_key.size() == 0 || m_encrypted_key_salt.size() == 0 || GetMasterKeyLength() == 0)
			return false;

		LockZeroBuffer<char> pass_buf(4*MAX_PASSWORD_LEN+1, false);

		if (!pass_buf.IsLocked())
			throw (-1);

		const char *pass = unicode_to_utf8(password, pass_buf.m_buf, pass_buf.m_len-1);

		if (!pass) {
			throw (-1);
		}

		LockZeroBuffer<unsigned char> pwkey(GetMasterKeyLength(), false);

		LockZeroBuffer<unsigned char> pwkeyHKDF(GetMasterKeyLength(), false);

		if (!pwkey.IsLocked())
			throw(-1);

		if (m_HKDF && !pwkeyHKDF.IsLocked())
			throw(-1);
	
		int result = EVP_PBE_scrypt(pass, strlen(pass), &m_encrypted_key_salt[0], 
			m_encrypted_key_salt.size(), m_N, m_R, m_P, scrypt_mem(), pwkey.m_buf,
			GetMasterKeyLength());

		if (result != 1)
			throw (-1);

		unsigned char adata[8];

		const int adata_len = sizeof(adata);

		memset(adata, 0, adata_len);

		int ivlen = m_HKDF ? HKDF_MASTER_IV_LEN : ORIG_MASTER_IV_LEN;

		const int taglen = BLOCK_TAG_LEN;

		unsigned char *ciphertext = &(m_encrypted_key)[0] + ivlen;
		int ciphertext_len = (int)m_encrypted_key.size() - ivlen - taglen;
		unsigned char *tag = &(m_encrypted_key)[0] + m_encrypted_key.size() - taglen;

		unsigned char *iv = &(m_encrypted_key)[0];

		if (ciphertext_len != MASTER_KEY_LEN)
			throw (-1);

		context = get_crypt_context(ivlen, AES_MODE_GCM);

		if (!context)
			throw(-1);

		if (m_HKDF) {
			if (!hkdfDerive(pwkey.m_buf, pwkey.m_len, pwkeyHKDF.m_buf, pwkeyHKDF.m_len, hkdfInfoGCMContent))
				throw(-1);
		}

		int ptlen = decrypt(ciphertext, ciphertext_len, adata, adata_len, tag, m_HKDF ? pwkeyHKDF.m_buf : pwkey.m_buf, iv, m_pKeyBuf->m_buf, context.get(), AES_MODE_GCM);

		if (ptlen != MASTER_KEY_LEN)
			throw (-1);

		// need to do it unconditionally because we use it for other things besides file data
		if (!this->InitGCMContentKey(this->GetMasterKey())) {
			throw(-1);
		}

		// Only derive the XChaCha20-Poly1305 content key when this volume uses it.
		if (m_ChaChaPoly1305) {
			if (!this->InitChaChaContentKey(this->GetMasterKey())) {
				throw(-1);
			}
		}

		if (m_VolumeName.size() > 0) {
			string vol;
			if (unicode_to_utf8(&m_VolumeName[0], vol)) {
				if (!decrypt_string_gcm(vol, GetGcmContentKey(), m_VolumeName))
					m_VolumeName = L"";
				if (m_VolumeName.size() > MAX_VOLUME_NAME_LENGTH)
					m_VolumeName.erase(MAX_VOLUME_NAME_LENGTH, wstring::npos);
			} else {
				m_VolumeName = L"";
			}
		}

	} catch (...) {
		bret = false;
	}	

	return bret;
}



bool CryptConfig::encrypt_key(const wchar_t* password, const BYTE* masterkey, string& base64encryptedmasterkey, string& scryptSalt, wstring& error_mes)
{
	bool bRet = true;

	shared_ptr<EVP_CIPHER_CTX> context = nullptr;

	unsigned char* encrypted_key = nullptr;

	LockZeroBuffer<unsigned char> pwkey(MASTER_KEY_LEN, false);
	LockZeroBuffer<unsigned char> pwkeyHKDF(MASTER_KEY_LEN, false);

	if (!pwkey.IsLocked() || !pwkeyHKDF.IsLocked()) {
		error_mes = LocUtils::GetStringFromResources(IDS_PWKEY_NOT_LOCKED);
		return false;
	}

	try {

		if (masterkey) {
			if (m_pKeyBuf) {
				error_mes = LocUtils::GetStringFromResources(IDS_MASTER_KEY_ALREADY_SET);
				return false;
			}

			m_pKeyBuf = new LockZeroBuffer<unsigned char>(DEFAULT_KEY_LEN, false);

			if (!m_pKeyBuf->IsLocked()) {
				error_mes = LocUtils::GetStringFromResources(IDS_CANNOT_LOCK_KEY_BUFFER);
				throw(-1);
			}

			m_keybuf_manager.RegisterBuf(m_pKeyBuf);

			memcpy(m_pKeyBuf->m_buf, masterkey, DEFAULT_KEY_LEN);
		}

		m_encrypted_key_salt.resize(SALT_LEN);

		if (!get_sys_random_bytes(&m_encrypted_key_salt[0], SALT_LEN)) {
			error_mes = LocUtils::GetStringFromResources(IDS_FAILED_GET_RANDOM);
			throw(-1);
		}

		LockZeroBuffer<char> utf8pass(256, false);
		if (!utf8pass.IsLocked()) {
			error_mes = LocUtils::GetStringFromResources(IDS_UTF8PASS_NOT_LOCKED);
			return false;
		}

		if (!unicode_to_utf8(password, utf8pass.m_buf, utf8pass.m_len - 1)) {
			error_mes = LocUtils::GetStringFromResources(IDS_CANNOT_CONVERT_PASS_UTF8);
			throw(-1);
		}


		int result = EVP_PBE_scrypt(utf8pass.m_buf, strlen(utf8pass.m_buf), &m_encrypted_key_salt[0],
			m_encrypted_key_salt.size(), m_N, m_R, m_P, scrypt_mem(), pwkey.m_buf,
			GetMasterKeyLength());

		if (result != 1) {
			error_mes = LocUtils::GetStringFromResources(IDS_KEY_DERIVATION_FAILED);
			throw(-1);
		}

		if (m_HKDF) {
			if (!hkdfDerive(pwkey.m_buf, pwkey.m_len, pwkeyHKDF.m_buf, pwkeyHKDF.m_len, hkdfInfoGCMContent)) {
				error_mes = LocUtils::GetStringFromResources(IDS_UNABLE_HKDF_ON_PWKEY);
				throw(-1);
			}
		}

		unsigned char iv[max(HKDF_MASTER_IV_LEN, ORIG_MASTER_IV_LEN)];

		int iv_len = m_HKDF ? HKDF_MASTER_IV_LEN : ORIG_MASTER_IV_LEN;

		if (!get_sys_random_bytes(iv, iv_len)) {
			error_mes = LocUtils::GetStringFromResources(IDS_UNABLE_GENERATE_IV);
			throw(-1);
		}

		unsigned char adata[8];

		const int adata_len = sizeof(adata);

		memset(adata, 0, adata_len);

		if (!InitGCMContentKey(GetMasterKey())) {
			error_mes = LocUtils::GetStringFromResources(IDS_UNABLE_INIT_GCM);
			throw(-1);
		}
		
		context = get_crypt_context(iv_len, AES_MODE_GCM);

		if (!context) {
			error_mes = LocUtils::GetStringFromResources(IDS_UNABLE_GET_GCM);
			throw(-1);
		}
		
		encrypted_key = new unsigned char[GetMasterKeyLength() + iv_len + BLOCK_TAG_LEN];

		memcpy(encrypted_key, iv, iv_len);
		
		int ctlen = encrypt(m_pKeyBuf->m_buf, GetMasterKeyLength(), adata, sizeof(adata), m_HKDF ? pwkeyHKDF.m_buf : pwkey.m_buf, 
							iv, (encrypted_key + iv_len), encrypted_key + iv_len + GetMasterKeyLength(), context.get(), AES_MODE_GCM);

		if (ctlen < 1) {
			error_mes = LocUtils::GetStringFromResources(IDS_UNABLE_ENCRYPT_MASTER_KEY);
			throw(-1);
		}
		
		const char* base64_key = base64_encode(encrypted_key, GetMasterKeyLength() + iv_len + BLOCK_TAG_LEN, base64encryptedmasterkey, false, true);

		if (!base64_key) {
			error_mes = LocUtils::GetStringFromResources(IDS_UNABLE_BASE64_ENCODE_KEY);
			throw(-1);
		}

		if (!base64_encode(&m_encrypted_key_salt[0], (DWORD)m_encrypted_key_salt.size(), scryptSalt, false, true)) {
			error_mes = LocUtils::GetStringFromResources(IDS_UNABLE_BASE64_ENCODE_SALT);
			throw(-1);
		}
	}
	catch (...) {
		bRet = false;
	}

	if (encrypted_key) {
		delete[] encrypted_key;
	}	

	return bRet;
}


bool CryptConfig::create(const WCHAR *path, const WCHAR *specified_config_file_path, const WCHAR *password, bool eme, bool plaintext, bool longfilenames, bool siv, bool chacha, bool reverse, int scryptN, const WCHAR *volume_name, bool disablestreams, int longnamemax, bool deterministicnames, bool configbackups, bool dirivbackups, bool longnamebackups, wstring& error_mes)
{

	if (specified_config_file_path && *specified_config_file_path == '\0')
		specified_config_file_path = NULL;

	m_basedir = path;

	bool bret = true;

	// record the per-filesystem backup switches in the config file
	m_ConfigBackups = configbackups;
	m_DirIVBackups = dirivbackups;
	m_LongNameBackups = longnamebackups;

	if (eme)
		m_EMENames = TRUE;
	else if (plaintext)
		m_PlaintextNames = TRUE;

	if (!m_PlaintextNames)
		m_LongNames = longfilenames;

	if (m_LongNames)
		m_LongNameMax = longnamemax;

	if (siv)
		m_AESSIV = true;

	if (chacha)
		m_ChaChaPoly1305 = true;

	if (m_AESSIV && m_ChaChaPoly1305) {
		error_mes = LocUtils::GetStringFromResources(IDS_CHACHA_AESSIV_CONFLICT);
		return false;
	}

	// Raw64 defaults to true, but must be disabled if PlaintextNames is active
    // (PlaintextNames implies filenames are not encrypted, so Base64 encoding is conflicting)
    m_Raw64 = !m_PlaintextNames;

	// HKDF default to true
	m_HKDF = true;

	if (reverse)
		m_reverse = true;	

	try {

		string fs_feature_disable_mask = disablestreams ? "40000" : "00000";

		wstring config_path;

		if (specified_config_file_path) {
			config_path = specified_config_file_path;
		} else {

			config_path = m_basedir;

			if (config_path[config_path.size() - 1] != '\\')
				config_path.push_back('\\');

			config_path += m_reverse ? REVERSE_CONFIG_NAME : CONFIG_NAME;

		}

		m_configPath = config_path;

		if (m_reverse && !m_AESSIV) {
			error_mes = LocUtils::GetStringFromResources(IDS_ONLY_AES256SIV_WITH_REVERSE);
			throw(-1);
		}

		if (m_reverse) {
			if (PathFileExists(&config_path[0])) {
				if (specified_config_file_path) {
					wchar_t buf[1024];
					swprintf_s(buf, _countof(buf), LocUtils::GetStringFromResources(IDS_CONF_PATH_ALREADY_EXIST).c_str(), config_path.c_str());
					error_mes = buf;
				} else {
					wchar_t buf[1024];
					swprintf_s(buf, _countof(buf), LocUtils::GetStringFromResources(IDS_CONF_PATH_HIDDEN_EXIST).c_str(), config_path.c_str());
					error_mes = buf;
				}
				throw(-1);
			}
		} else {
			if (!can_delete_directory(&m_basedir[0], TRUE)) {
				error_mes = LocUtils::GetStringFromResources(IDS_DIR_NOT_EMPTY);
				throw(-1);
			}
		}			

		m_N = 1<<scryptN;
		m_R = 8;
		m_P = 1;

		m_pKeyBuf = new LockZeroBuffer<unsigned char>(DEFAULT_KEY_LEN, false);

		if (!m_pKeyBuf->IsLocked()) {
			error_mes = LocUtils::GetStringFromResources(IDS_CANNOT_LOCK_KEY_BUFFER);
			throw(-1);
		}

		if (!get_sys_random_bytes(m_pKeyBuf->m_buf, GetMasterKeyLength())) {
			error_mes = LocUtils::GetStringFromResources(IDS_UNABLE_GENERATE_MASTER_KEY);
			throw(-1);
		}

		m_keybuf_manager.RegisterBuf(m_pKeyBuf);
		
		m_Version = 2;

		if (m_PlaintextNames || deterministicnames) {
			m_DirIV = false;
		} else {
			m_DirIV = true;
		}

		string base64key;
		string scryptSalt;
		if (!encrypt_key(password, nullptr, base64key, scryptSalt, error_mes)) {
			return false;
		}

		auto base64_key = base64key.c_str();

		string volume_name_utf8;

		if (volume_name && wcslen(volume_name)) {
			wstring vol = volume_name;
			if (vol.size() > MAX_VOLUME_NAME_LENGTH)
				vol.erase(MAX_VOLUME_NAME_LENGTH, wstring::npos);
			if (!encrypt_string_gcm(vol, GetGcmContentKey(), volume_name_utf8)) {
				error_mes = LocUtils::GetStringFromResources(IDS_CANNOT_ENCRYPT_VOLUME_NAME);
				throw(-1);
			}
		}

		auto File = cppcryptfs::unique_ptr<FILE>(_wfopen_s, fclose, &config_path[0], L"wb");
		auto fl = File.get();

		if (!fl) {
			error_mes = LocUtils::GetStringFromResources(IDS_CANNOT_CREATE_CONF);
			throw(-1);
		}

		fprintf(fl, "{\n");

		wstring prodName, prodVersion, prodCopyright;

		if (GetProductVersionInfo(prodName, prodVersion, prodCopyright)) {
			string creator_str;
			wstring wcreator = prodName + L" v" + prodVersion;
			const char *creator = unicode_to_utf8(&wcreator[0], creator_str);
			if (creator)
				fprintf(fl, "\t\"Creator\": \"%s\",\n", creator);
		}

		fprintf(fl, "\t\"EncryptedKey\": \"%s\",\n", base64_key);		
		const char* base64_salt = scryptSalt.c_str();
		fprintf(fl, "\t\"ScryptObject\": {\n");
		fprintf(fl, "\t\t\"Salt\": \"%s\",\n", base64_salt);
		fprintf(fl, "\t\t\"N\": %d,\n", m_N);
		fprintf(fl, "\t\t\"R\": %d,\n", m_R);
		fprintf(fl, "\t\t\"P\": %d,\n", m_P);
		fprintf(fl, "\t\t\"KeyLen\": %u\n", GetMasterKeyLength());
		fprintf(fl, "\t},\n");
		fprintf(fl, "\t\"Version\": %d,\n", m_Version);
		fprintf(fl, "\t\"VolumeName\": \"%s\",\n", volume_name_utf8.c_str());
		fprintf(fl, "\t\"FsFeatureDisableMask\": \"%s\",\n", fs_feature_disable_mask.c_str());
		// a diriv exists only in forward mode with non-deterministic encrypted
		// names, a .name file only with long names, so the switches for them are
		// stored and acted on only when there is something to back up
		const bool diriv_backups = m_DirIVBackups && m_DirIV && !m_reverse;
		const bool longname_backups = m_LongNameBackups && m_LongNames && !m_reverse;

		fprintf(fl, "\t\"EnableConfigBackups\": %s,\n", m_ConfigBackups ? "true" : "false");
		fprintf(fl, "\t\"EnableDirIVBackups\": %s,\n", diriv_backups ? "true" : "false");
		fprintf(fl, "\t\"EnableLongNameBackups\": %s,\n", longname_backups ? "true" : "false");
		fprintf(fl, "\t\"FeatureFlags\": [\n");
		if (m_EMENames)
			fprintf(fl, "\t\t\"EMENames\",\n");
		if (m_LongNames)
			fprintf(fl, "\t\t\"LongNames\",\n");
		if (m_PlaintextNames)
			fprintf(fl, "\t\t\"PlaintextNames\",\n");
		else if (m_DirIV)
			fprintf(fl, "\t\t\"DirIV\",\n");
		if (m_LongNames && m_LongNameMax != MAX_LONGNAMEMAX)
			fprintf(fl, "\t\t\"LongNameMax\",\n");
		if (m_AESSIV)
			fprintf(fl, "\t\t\"AESSIV\",\n");
		if (m_HKDF)
			fprintf(fl, "\t\t\"HKDF\",\n");
		if (m_Raw64)
			fprintf(fl, "\t\t\"Raw64\",\n");
		// XChaCha20-Poly1305 and GCMIV128 are mutually exclusive content
		// encryption flags; output whichever this volume uses.
		if (m_ChaChaPoly1305)
			fprintf(fl, "\t\t\"XChaCha20Poly1305\"\n");
		else
			fprintf(fl, "\t\t\"GCMIV128\"\n");
		if (m_LongNames && m_LongNameMax != MAX_LONGNAMEMAX) {
			fprintf(fl, "\t],\n");
			string s = "\t\"LongNameMax\": " + to_string(m_LongNameMax) + "\n";
			fprintf(fl, s.c_str());
		} else {
			fprintf(fl, "\t]\n");
		}
		fprintf(fl, "}\n");

		// close before touching the attributes or copying the file, so
		// nothing is left in the stdio buffer
		File.reset();

		DWORD attr = GetFileAttributesW(&config_path[0]);
		if (attr != INVALID_FILE_ATTRIBUTES) {
			attr |= FILE_ATTRIBUTE_READONLY | (m_reverse && !specified_config_file_path ? FILE_ATTRIBUTE_HIDDEN : 0);
			SetFileAttributes(&config_path[0], attr);
		}

		if (m_DirIV && !m_reverse) {
			if (!create_dir_iv(NULL, &m_basedir[0])) {
				error_mes = LocUtils::GetStringFromResources(IDS_CANNOT_CREATE_DIRIV);
				throw(-1);
			}
		}

		// leave the first backups behind right away, so the new fs is
		// protected before it has ever been mounted
		backup_config_file();

		if (diriv_backups) {
			wstring diriv_path = m_basedir;

			if (diriv_path.size() > 0 && diriv_path[diriv_path.size() - 1] != '\\')
				diriv_path.push_back('\\');

			diriv_path += DIR_IV_NAME;

			if (!backup_dir_iv_file(diriv_path)) {
				DbgPrint(L"create: unable to back up %s\n", diriv_path.c_str());
			}
		}

	} catch (...) {

		if (error_mes.size() < 1)
			error_mes = LocUtils::GetStringFromResources(IDS_MEMORY_ALLOCATION_FAILURE);

		bret = false;
	}

	

	return bret;
}

unsigned long long CryptConfig::scrypt_mem()
{
	// e.g. N = 131072 requires 128MB of memory.  Add 8MB extra just to be safe.
	return static_cast<unsigned long long>((m_N * 1024ULL) + (8ULL * 1024 * 1024));
}

bool CryptConfig::InitGCMContentKey(const BYTE *key)
{
	if (!m_HKDF)
		return true;

	m_pGcmContentKey = new LockZeroBuffer<BYTE>(MASTER_KEY_LEN, false);

	if (!m_pGcmContentKey->IsLocked())
		return false;

	m_keybuf_manager.RegisterBuf(m_pGcmContentKey);

	
	if (!hkdfDerive(key, MASTER_KEY_LEN, m_pGcmContentKey->m_buf, m_pGcmContentKey->m_len, hkdfInfoGCMContent))
		return false;
	
	return true;
}

bool CryptConfig::InitChaChaContentKey(const BYTE *key)
{
	if (!m_HKDF)
		return true;

	m_pChaChaContentKey = new LockZeroBuffer<BYTE>(MASTER_KEY_LEN, false);

	if (!m_pChaChaContentKey->IsLocked())
		return false;

	m_keybuf_manager.RegisterBuf(m_pChaChaContentKey);

	if (!hkdfDerive(key, MASTER_KEY_LEN, m_pChaChaContentKey->m_buf, m_pChaChaContentKey->m_len, hkdfInfoChaChaContent))
		return false;

	return true;
}

