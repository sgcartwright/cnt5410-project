# Threat Model for Secure Object Store

  

#### Resources:

*   STRIDE: [https://learn.microsoft.com/en-us/previous-versions/commerce-server/ee823878(v=cs.20)](https://learn.microsoft.com/en-us/previous-versions/commerce-server/ee823878\(v=cs.20\))
    

  

### Threat model:

1.  Participants:
    *   Users / clients who want to store and download objects
        
    *   Server who stores objects
        
2.  Adversaries & Goals:
    *   Users
        *   Snoop or modify objects they don’t own / have access to
            
    *   Server
        *   Cheat and not store objects
            
        *   Hold objects as ransom
            
        *   Snoop on objects
            
    *   Criminals
        *   Steal data or harvest data
            
3.  Trust Assumptions:
    *   Adversaries are computationally bounded; adversaries can’t break standard cryptographic primitives if keys are long enough
        
    *   User credentials not compromised
        
    *   Hardware
        
    *   Server following protocol (honest-but-curious)
        
4.  Specific Threats:
    *   Malicious client prevents other clients from using service (DoS)
        
    *   Malicious getting modifying objects they can only read
        
    *   Curious server learns about clients objects
        *   [Nemotron] Server - **modify or corrupt stored objects** (integrity violation) without detection.
            
    *   Malicious client reads other client’s file without access
        
    *   Attacker spoofing client
        
    *   Attacker on the network eavesdropping, modifying traffic
        
    *   [Suggested by Nemotron]: Upload malware or illicit content to trigger legal takedowns or compromise other clients.
        

  
  

### Security requirements:

*   Audit logging
    
*   Participants (client and server) have to be authenticated
    
*   Confidentiality and integrity protection on objects
    *   Client-side cryptographic operations
        
*   Rate and storage limits for client