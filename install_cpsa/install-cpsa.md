# Installing CPSA

To make it easier to install CPSA, we have prepared these scripts to get you Haskell and CPSA.

## Windows

If you are using PowerShell 5, use the following in an administrative PowerShell prompt to install.
```
powershell.exe -ExecutionPolicy Bypass -File .\install-cpsa.ps1
```

If you are using PowerShell 7, use the following in an administrative PowerShell prompt to install.
```
pwsh.exe -ExecutionPolicy Bypass -File .\install-cpsa.ps1
```

## MacOS/Linux

In a shell, run the following
```
chmod +x install-cpsa.sh
./install-cpsa.sh
```

If you get an error that looks something like
```
/usr/bin/env: ‘bash\r’: No such file or directory 
/usr/bin/env: use -[v]S to pass options in shebang lines
```

Run the following and then go back and run the script again:
```
sed -i 's/\r$//' install-cpsa.md
```
