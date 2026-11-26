class AuthenticationError(Exception):
    # проверка подлинности не пройдена: AAD, шифртекст или тег изменены.
    pass
