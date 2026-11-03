"""Hard-coded demo accounts shared by both apps (lab only)."""

USERS = {
    "alice": "wonderland",
    "bob": "builder",
}


def check_credentials(username: str, password: str) -> bool:
    return USERS.get(username) == password
