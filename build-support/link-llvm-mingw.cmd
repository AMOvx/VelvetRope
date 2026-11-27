@echo off
rem llvm-mingw ships libunwind instead of libgcc/libgcc_eh: empty stubs + -lunwind.
x86_64-w64-mingw32-clang -L "%~dp0lib" %* -lunwind
