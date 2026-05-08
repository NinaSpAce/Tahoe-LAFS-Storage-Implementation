from fastapi import FastAPI, Depends
import requests
from pydantic import BaseModel
from tokens import create_token, authorize
from fastapi.openapi.utils import get_openapi
from file_encryptionABE import encrypt_file, decrypt_file, encrypt_aeskey, decrypt_aeskey, init_abe
from mongo import add_metadata, find_metadata, update_metadata, delete_metadata


DIRCAP= "URI%3ADIR2%3Amf6sxfozahywxkncq4r3q7lyu4%3Apgzyoqjvdj5erj76nq7nk2hlyxjz6jeje6e3mqsgnno3xvsslisa"
directoryuri= f"http://localhost/tahoe/uri/{DIRCAP}"
# fileuri= f"http://localhost/tahoe/uri/{FILECAP}?t=json"

app = FastAPI(root_path="/app")

class TokenRequest(BaseModel):
    id: str
    role: str

@app.on_event("startup")
def startup_event():
    init_abe(["admin", "owner"])

@app.post("/token")
def get_token(data: TokenRequest):
     token = create_token({
        "sub": data.id,
        "role": data.role
    })
     return {"token": token}

@app.get("/read_directory")
def read_a_directory(token=Depends(authorize)):
    response = requests.get(f"{directoryuri}?t=json")
    return { "status": response.status_code,"data": response.text}

@app.get("/read_file")
def read_file(filename, token=Depends(authorize)):
    metadata = find_metadata(filename)
    if not metadata:
        return {"error": "File not found"}
    response = requests.get(f"{directoryuri}/{filename}")
    return {
        "data": response.text,
        "cap": metadata["cap"],
    }
    
@app.post("/upload_file")
def upload_file(filename: str, policy: str, token=Depends(authorize)):
    encrpyted_aes_key = encrypt_aeskey(policy)
    encrypted_file= encrypt_file(filename)
    files = {"file": (filename, encrypted_file)}
    response = requests.post(f"{directoryuri}/?t=upload", files=files)
    mongodb_response = add_metadata(filename, response.text, encrpyted_aes_key, policy)
    return { 
        "cap": response.text,
        "mongo_inserted_id": str(mongodb_response.inserted_id),
    }
    
@app.put("/update_file_policy")
def change_file_access_policy(filename: str, new_policy: str, token=Depends(authorize)):
    metadata = find_metadata(filename)
    if not metadata:
        return {"error": "File not found"}
    new_encrypted_key = encrypt_aeskey(new_policy)
    mongodb_response = update_metadata(filename, metadata["cap"], new_encrypted_key, new_policy)
    return {
        "New Encypted Key": new_encrypted_key,
        "# of documents modified": str(mongodb_response.modified_count),
        }

@app.delete("/unlink_file")
def unlink_file(filename: str, token=Depends(authorize)):
    response = requests.delete(f"{directoryuri}/{filename}")
    mongo_response = delete_metadata(filename)
    return { 
        "cap": response.text,
        "mongo_deleted_count": str(mongo_response.deleted_count),
    }
