# Design Document for Secure Object Store

#### Basic functionality

*   Server stores files and allows clients to read/write
    
*   Clients can read/write their own objects and also share them (read/write) with other users
    

  

#### Design philosophy:

*   Dumb server
    
*   Complexity on the client
    *   Most of the cryptography → client-side cryptography
        
    *   Sharing of objects also
        

  

#### What is an object?

*   Unique identifier (object_id)
    
*   Byte array of data
    
*   Metadata
    

  

#### Object storage on the server

*   Files on the file system
    *   <object_id>.data
        
    *   <object_id>.json
        
    *   create subdir with the first 2 bytes of object_id
        

  
Q: Do we need a Python class for this?

*   Maybe an object class that wraps the data and metadata
    

  
  

#### How are users authenticated?

*   Username + password (+ second factor)
    *   Each user has a public-private key pair
        

  

#### How are objects encrypted and integrity protected?

*   AEAD - e.g., AES-GCM
    
*   Each object gets its own encryption key
    
*   python cryptography
    

  

#### How does Alice keep track of her objects?

*   list functionality for all objects she owns
    
*   Alice stores _on the server_ a special “index” object that lists all of her objects
    

  

#### How can Alice share an object with another user?

*   Alice create and signs tokens to objects she wants to share
    *   Token contains
        *   Bob’s public key
            
        *   Object identifier
            
        *   Expiration
            
        *   Access right (read/write)
            
    *   Signed by Alice’s private key
        

  

#### How does the client-side cryptography work?

*   Password + salt → master secret key (PBDKF2)
    
*   Generate a public-private key pair
    *   Encrypted with the master secret key
        
    *   Server stores public key for each user
        
*   For each object, generate an AES key and we encrypt it with master key or another public-private keypair
    *   Stored in the object header as an envelop
        

  
Q: Do we need a Python class for the cryptographic operations?

*   yes, maybe multiple
    

  

#### Architecture (Draft):

*   [client.py](http://client.py) [config file containing server connection info and client-side config?]
    *   Commands:
        1.  signup      # command to create a new account and set of keys
            
        2.  list            # list all of the files owned
            
        3.  info <object_id>        # shows information on an object
            *   should not reveal if it exists if user has no access to it
                
        4.  read <object_id>       # read object data
            
        5.  write <object_id> <data>      # write object data
            *   check sufficient storage quota
                
        6.  share <user_publickey> <object_id> <access rights> <expiration>  
            *   creates and signs tokens
                
        7.  delete <object_id>
            
*   [server.py](http://server.py) [config file]
    *   Commands:
        1.  daemon            # starts the server and listen for connections
            
    *   Server will do logging for auditing purposes (for each read/write it receives)
        

  
Q: How well does this match our threat model?

*   fairly well (some functionality like malware scanning not supported)
    

  

#### Notes:

*