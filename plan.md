\# Log Injection  

Successful log injection attacks can cause bogus log events, mask malicious behavior, 

and trigger cross-site scripting or command injection (https://owasp.org/www

community/attacks/Log\_Injection). We’ll use a packet creation tool such as Scapy or 

Burpsuite to inject the payload, then use elk to view them and how they were processed. 

We will then demonstrate correct defensive programming technique to prevent the 

injection. 

