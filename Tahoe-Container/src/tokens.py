import datetime as dt
from dotenv import load_dotenv
import jwt 
from jwt import ExpiredSignatureError, InvalidTokenError
import os
from fastapi import Depends, HTTPException
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

header = HTTPBearer()
load_dotenv()
SECRET_KEY = os.getenv("SECRET_KEY")


ALGORITHM = "HS256"

def create_token(data: dict):
    to_encode = data.copy()
    expire = dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=24)
    to_encode["exp"] = expire
    token = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return token
    
def verify_token(token: str):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        return {
            "data": payload,
            "fresh_token": None
        }
    except ExpiredSignatureError:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM],options={"verify_exp": False})
        payload.pop("exp", None)
        new_token = create_token(payload)
        raise HTTPException(status_code=401,detail={"message": "token expired","fresh_token": new_token})
    except InvalidTokenError:
        raise HTTPException(status_code=401, detail="invalid token")

def authorize(authHeader: HTTPAuthorizationCredentials = Depends(header)):
    token_encoded = authHeader.credentials
    token_decoded = verify_token(token_encoded)

    return token_decoded