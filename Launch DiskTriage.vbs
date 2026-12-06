Option Explicit
Dim shell, files, folder, python, packaged, command
Set shell = CreateObject("WScript.Shell")
Set files = CreateObject("Scripting.FileSystemObject")
folder = files.GetParentFolderName(WScript.ScriptFullName)
python = folder & "\.venv\Scripts\pythonw.exe"
packaged = folder & "\output\app-1.3\DiskTriage\DiskTriage.exe"
If Not files.FileExists(packaged) Then packaged = folder & "\output\app\DiskTriage\DiskTriage.exe"
shell.CurrentDirectory = folder
If files.FileExists(packaged) Then
    command = Chr(34) & packaged & Chr(34)
ElseIf files.FileExists(python) Then
    command = Chr(34) & python & Chr(34) & " -m disktriage.desktop"
Else
    MsgBox "Run scripts\setup.ps1 first, or use the portable app in output\app\DiskTriage.", vbInformation, "DiskTriage setup"
    WScript.Quit 1
End If
shell.Run command, 0, False
