/* STRATA launcher. Only the private runtime beside this executable is used. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wchar.h>

#define PATH_CAP 32768

static WCHAR root[PATH_CAP], runtime[PATH_CAP], tool[PATH_CAP];
static WCHAR tcl[PATH_CAP], tk[PATH_CAP], arguments[PATH_CAP];

static int fail(BOOL testing, const WCHAR *message) {
    if (!testing) MessageBoxW(NULL, message, L"STRATA", MB_OK | MB_ICONERROR);
    return 1;
}

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE prev, PWSTR params, int show) {
    BOOL testing = wcscmp(params, L"--smoke-test") == 0;
    DWORD size = GetModuleFileNameW(NULL, root, PATH_CAP);
    if (!size || size >= PATH_CAP - 100)
        return fail(testing, L"Move the entire STRATA folder to a shorter path.");
    WCHAR *separator = wcsrchr(root, L'\\');
    if (!separator) return fail(testing, L"Unable to locate the STRATA folder.");
    *separator = 0;
    swprintf(runtime, PATH_CAP, L"%ls\\runtime", root);
    swprintf(tool, PATH_CAP, L"%ls\\%ls", runtime, testing ? L"python.exe" : L"pythonw.exe");
    swprintf(arguments, PATH_CAP, L"\"%ls\" -I -B -m strata %ls", tool, testing ? L"selftest" : L"gui");
    swprintf(tcl, PATH_CAP, L"%ls\\tcl\\tcl8.6", runtime);
    swprintf(tk, PATH_CAP, L"%ls\\tcl\\tk8.6", runtime);
    if (!SetEnvironmentVariableW(L"STRATA_STANDALONE", L"1") ||
        !SetEnvironmentVariableW(L"TCL_LIBRARY", tcl) ||
        !SetEnvironmentVariableW(L"TK_LIBRARY", tk))
        return fail(testing, L"Could not configure the bundled STRATA runtime.");

    STARTUPINFOW startup = {0};
    PROCESS_INFORMATION process = {0};
    startup.cb = sizeof(startup);
    if (!CreateProcessW(tool, arguments, NULL, NULL, FALSE, CREATE_NO_WINDOW,
                        NULL, runtime, &startup, &process))
        return fail(testing, L"STRATA could not start. Extract the entire ZIP and keep STRATA.exe beside its runtime folder.");
    CloseHandle(process.hThread);
    WaitForSingleObject(process.hProcess, INFINITE);
    DWORD status = 1;
    GetExitCodeProcess(process.hProcess, &status);
    CloseHandle(process.hProcess);
    if (status != 0)
        return fail(testing, L"STRATA could not finish. Check that the complete runtime folder is present and that the local server can start.");
    return 0;
}
