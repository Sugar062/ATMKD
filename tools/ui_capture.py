"""Capture only this process's Tk client window, never an arbitrary desktop region."""
import ctypes as C
import os
from PIL import Image


def capture_window(window,path):
    if os.name!="nt":raise OSError("Window capture uses Windows PrintWindow.")
    window.update_idletasks();window.update()
    user=C.WinDLL("user32",use_last_error=True);gdi=C.WinDLL("gdi32",use_last_error=True)
    user.GetParent.argtypes=[C.c_void_p];user.GetParent.restype=C.c_void_p
    user.GetDC.argtypes=[C.c_void_p];user.GetDC.restype=C.c_void_p
    user.ReleaseDC.argtypes=[C.c_void_p,C.c_void_p]
    user.PrintWindow.argtypes=[C.c_void_p,C.c_void_p,C.c_uint];user.PrintWindow.restype=C.c_int
    user.GetWindowThreadProcessId.argtypes=[C.c_void_p,C.POINTER(C.c_uint32)]
    gdi.CreateCompatibleDC.argtypes=[C.c_void_p];gdi.CreateCompatibleDC.restype=C.c_void_p
    gdi.CreateCompatibleBitmap.argtypes=[C.c_void_p,C.c_int,C.c_int];gdi.CreateCompatibleBitmap.restype=C.c_void_p
    gdi.SelectObject.argtypes=[C.c_void_p,C.c_void_p];gdi.SelectObject.restype=C.c_void_p
    gdi.GetDIBits.argtypes=[C.c_void_p,C.c_void_p,C.c_uint,C.c_uint,C.c_void_p,C.c_void_p,C.c_uint]
    gdi.DeleteObject.argtypes=[C.c_void_p];gdi.DeleteDC.argtypes=[C.c_void_p]
    hwnd=user.GetParent(window.winfo_id()) or window.winfo_id();pid=C.c_uint32()
    user.GetWindowThreadProcessId(hwnd,C.byref(pid))
    if pid.value!=os.getpid():raise RuntimeError("Refusing to capture a window from another process.")
    width,height=window.winfo_width(),window.winfo_height();dc=user.GetDC(hwnd);memory=gdi.CreateCompatibleDC(dc)
    bitmap=gdi.CreateCompatibleBitmap(dc,width,height);old=gdi.SelectObject(memory,bitmap)
    class Header(C.Structure):
        _fields_=[("size",C.c_uint32),("width",C.c_int32),("height",C.c_int32),("planes",C.c_uint16),("bits",C.c_uint16),("compression",C.c_uint32),("image_size",C.c_uint32),("xppm",C.c_int32),("yppm",C.c_int32),("used",C.c_uint32),("important",C.c_uint32)]
    info=Header(size=40,width=width,height=-height,planes=1,bits=32,compression=0)
    buffer=C.create_string_buffer(width*height*4)
    try:
        if not user.PrintWindow(hwnd,memory,3):raise OSError("PrintWindow could not capture this Tk window.")
        if not gdi.GetDIBits(memory,bitmap,0,height,buffer,C.byref(info),0):raise OSError("Window bitmap extraction failed.")
        Image.frombuffer("RGB",(width,height),buffer,"raw","BGRX",0,1).save(path)
    finally:
        gdi.SelectObject(memory,old);gdi.DeleteObject(bitmap);gdi.DeleteDC(memory);user.ReleaseDC(hwnd,dc)
