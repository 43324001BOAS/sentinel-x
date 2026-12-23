import cv2, numpy as np
def decode_qr(data: bytes):
    arr=np.frombuffer(data,dtype=np.uint8)
    image=cv2.imdecode(arr,cv2.IMREAD_COLOR)
    if image is None: return {"decoded":False,"error":"File bukan gambar yang dapat dibaca."}
    detector=cv2.QRCodeDetector()
    value,points,_=detector.detectAndDecode(image)
    if not value: return {"decoded":False,"error":"QR tidak ditemukan atau tidak dapat dibaca."}
    return {"decoded":True,"content":value,"type":"url" if value.lower().startswith(("http://","https://")) else "text"}
