/* Read-only diagnostics plus uniquely named create/write/delete probes.
 * Does not modify permissions, system settings, or existing user files.
 */
#include <windows.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

static void probe(FILE *log, const wchar_t *path, SECURITY_ATTRIBUTES *security, const wchar_t *label)
{
    wchar_t file_path[4096];
    HANDLE file;
    DWORD error, written = 0;
    BOOL result = CreateDirectoryW(path, security);
    error = result ? 0 : GetLastError();
    fwprintf(log, L"%ls mkdir=%d error=%lu path=%ls\n", label, result, error, path);
    if (!result) return;
    swprintf(file_path, 4096, L"%ls\\probe.txt", path);
    file = CreateFileW(file_path, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        fwprintf(log, L"  file create error=%lu\n", GetLastError());
    } else {
        result = WriteFile(file, "x", 1, &written, NULL);
        fwprintf(log, L"  file write=%d bytes=%lu error=%lu\n", result, written, result ? 0 : GetLastError());
        CloseHandle(file);
        DeleteFileW(file_path);
    }
    result = RemoveDirectoryW(path);
    fwprintf(log, L"  cleanup=%d error=%lu\n", result, result ? 0 : GetLastError());
}

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE previous, LPWSTR arguments, int show)
{
    wchar_t executable_dir[4096], log_path[4096], base[4096], path[4096], sddl[4096];
    wchar_t *end, *sid = NULL, *legacy;
    HANDLE token;
    DWORD needed, value, bytes;
    TOKEN_USER *user;
    SECURITY_ATTRIBUTES security = {sizeof(security), NULL, FALSE};
    const wchar_t *names[] = {L"TMP", L"TEMP", L"LOCALAPPDATA"};
    FILE *log;
    size_t i;

    GetModuleFileNameW(NULL, executable_dir, 4096);
    end = wcsrchr(executable_dir, L'\\');
    *end = L'\0';
    swprintf(log_path, 4096, L"%ls\\temp-diagnostics.log", executable_dir);
    log = _wfopen(log_path, L"w, ccs=UTF-8");
    if (!log) return 1;
    fwprintf(log, L"pid=%lu\n", GetCurrentProcessId());
    OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token);
    fwprintf(log, L"restricted_token=%d\n", IsTokenRestricted(token));
    value = 0;
    GetTokenInformation(token, TokenIsAppContainer, &value, sizeof(value), &bytes);
    fwprintf(log, L"app_container=%lu\n", value);
    value = 0;
    GetTokenInformation(token, TokenElevationType, &value, sizeof(value), &bytes);
    fwprintf(log, L"elevation_type=%lu\n", value);
    GetTokenInformation(token, TokenIntegrityLevel, NULL, 0, &needed);
    TOKEN_MANDATORY_LABEL *integrity = malloc(needed);
    if (GetTokenInformation(token, TokenIntegrityLevel, integrity, needed, &needed)) {
        DWORD *level = GetSidSubAuthority(integrity->Label.Sid, *GetSidSubAuthorityCount(integrity->Label.Sid) - 1);
        fwprintf(log, L"integrity_level=0x%lx\n", *level);
    }
    free(integrity);
    GetTokenInformation(token, TokenUser, NULL, 0, &needed);
    user = malloc(needed);
    GetTokenInformation(token, TokenUser, user, needed, &needed);
    ConvertSidToStringSidW(user->User.Sid, &sid);
    fwprintf(log, L"user=%ls\n", sid);
    swprintf(sddl, 4096, L"D:(A;;FA;;;%ls)", sid);
    ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &security.lpSecurityDescriptor, NULL);
    for (i = 0; i < 3; i++) {
        GetEnvironmentVariableW(names[i], base, 4096);
        fwprintf(log, L"%ls=%ls\n", names[i], base);
        swprintf(path, 4096, L"%ls\\smtp-diagnostic-%lu-%zu-default", base, GetCurrentProcessId(), i);
        probe(log, path, NULL, L"default ACL");
        swprintf(path, 4096, L"%ls\\smtp-diagnostic-%lu-%zu-pyinstaller", base, GetCurrentProcessId(), i);
        probe(log, path, &security, L"PyInstaller ACL");
    }
    GetTempPathW(4096, base);
    fwprintf(log, L"GetTempPathW=%ls\n", base);
    legacy = _wtempnam(base, L"_MEIdiag");
    fwprintf(log, L"_wtempnam=%ls\n", legacy ? legacy : L"NULL");
    if (legacy) probe(log, legacy, &security, L"original bootloader algorithm");
    free(legacy);
    swprintf(path, 4096, L"%ls\\smtp-diagnostic-%lu-workspace", executable_dir, GetCurrentProcessId());
    probe(log, path, &security, L"executable directory");
    LocalFree(security.lpSecurityDescriptor);
    LocalFree(sid);
    free(user);
    CloseHandle(token);
    fclose(log);
    if (!wcsstr(arguments, L"--silent")) {
        MessageBoxW(NULL, L"Temporary-directory diagnostics saved to build\\temp-diagnostics.log. No settings or permissions were changed.", L"SMTP build diagnostics", MB_OK | MB_ICONINFORMATION);
    }
    return 0;
}
