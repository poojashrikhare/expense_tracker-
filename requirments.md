Method	Endpoint	Purpose	Authentication
POST	/signup	Register user	No
POST	/login	Login user	No     done
GET	/me	Get logged-in user	Yes   done 
PUT	/me	Update user profile	Yes     done
GET	/balance	Get current balance	Yes done
POST	/transactions	Add income or expense	Yes
GET	/transactions	Get all user transactions	Yes
GET	/transactions/{id}	Get single transaction	Yes
PUT	/transactions/{id}	Update transaction	Yes
DELETE	/transactions/{id}	Delete transaction	Yes
GET	/summary	Get financial summary	Yes




Rest API
https://chatgpt.com/share/6b2bf656-11d0-83ec-9337-c4c5ece5e2f9

https://whimsical.com/expense-tracker-JHMmAZKorPskAzsHfV3bae

https://chatgpt.com/share/6b2e3270-d7f0-83ec-8fdb-6acd86effc46 - project structure

Authentication configuration:
Set `JWT_SECRET_KEY` in `.env` to a random secret of at least 32 bytes. Login returns a bearer token that expires after 30 minutes.

what is Authen ?

what is schema ?

