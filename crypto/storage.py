import json
from .config import USERS_DB
from .config import ENCRYPTED_DIR

class UserStorage:

    @staticmethod
    def load_users():

        if not USERS_DB.exists():

            USERS_DB.write_text("{}")

        with open(USERS_DB, "r") as f:

            return json.load(f)

    @staticmethod
    def save_users(users):

        with open(USERS_DB, "w") as f:

            json.dump(
                users,
                f,
                indent=4
            )

    @staticmethod
    def user_exists(username):

        users = UserStorage.load_users()

        return username in users

    @staticmethod
    def get_user(username):

        users = UserStorage.load_users()

        return users.get(username)

    @staticmethod
    def add_user(username, data):

        users = UserStorage.load_users()

        users[username] = data

        UserStorage.save_users(users)

    @staticmethod
    def get_all_users():

        return UserStorage.load_users()







class PackageStorage:

    @staticmethod
    def get_packages(username):

        folder = ENCRYPTED_DIR / username

        if not folder.exists():

            return []

        inbox = []

        for file in sorted(

            folder.glob("*.package"),

            reverse=True

        ):

            with open(file, "r") as f:

                package = json.load(f)

            inbox.append({

                "file": file.name,

                "sender": package.get(

                    "sender",

                    "Unknown"

                ),

                "receiver": package.get(

                    "receiver",

                    ""

                ),

                "type": package.get(

                    "type",

                    ""

                ),

                "timestamp": package.get(

                    "timestamp",

                    ""

                ),

                "filename": package.get(

                    "filename",

                    ""

                )

            })

        return inbox