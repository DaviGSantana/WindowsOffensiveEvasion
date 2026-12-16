#include <Windows.h>
#include <iostream>

// Function that imports common GUI WinAPIs but never uses them
void InitWindowSubsystem() {
    if (GetCurrentProcessId() == 0) {
        BOOL b = FALSE;
        int n = 0;
        LRESULT lr = 0;
        HRESULT hr = S_OK;
        DWORD dw = 0;
        HWND hWnd = NULL;
        HDC hDc = NULL;
        HICON hIco = NULL;

        b = GetClientRect(NULL, NULL);
        n = DrawTextW(NULL, NULL, NULL, NULL, NULL);
        b = SetWindowTextW(NULL, NULL);
        b = InvalidateRect(NULL, NULL, NULL);
        lr = SendMessageW(NULL, NULL, NULL, NULL);
        hIco = LoadIconW(NULL, NULL);
        n = GetSystemMetrics(NULL);
        b = EnumWindows(NULL, NULL);
        hWnd = GetForegroundWindow();
        hDc = GetDC(NULL);
        n = ReleaseDC(NULL, hDc);
        hr = CoInitializeEx(NULL, NULL);
        CoUninitialize();
        dw = ExpandEnvironmentStringsW(NULL, NULL, NULL);
        b = GetUserNameW(NULL, NULL);
    }
}

int main(){
    InitWindowSubsystem();
}

