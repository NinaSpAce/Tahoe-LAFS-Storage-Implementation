from pymongo import MongoClient
from pymongo.server_api import ServerApi

uri = "mongodb+srv://ninamae02_db_user:UXG3ExxMFgFUnu90@tahoe-project.0urhak9.mongodb.net/?appName=tahoe-project"
    
def get_cluster():
    cluster = MongoClient(uri, server_api=ServerApi('1'))
    return cluster
    # end example code here
cluster = get_cluster()
db = cluster["tahoe"]

def add_metadata(filename, capability, e_aes_key, policy):
    response= db.metadata.insert_one({"filename": filename, "cap": capability, "encrypt_aes_key": e_aes_key, "policy": policy})
    return response
def find_metadata(filename):
    response = db.metadata.find_one({"filename": filename})
    return response

def update_metadata(filename, capability, new_e_aes_key, new_policy):
    response = db.metadata.update_one(filter={"filename": filename}, upsert=True,update=({"$set": {"filename": filename, "cap": capability, "encrypt_aes_key": new_e_aes_key, "policy": new_policy}}))
    return response

def delete_metadata(filename):
    response = db.metadata.delete_one({"filename": filename})
    return response
