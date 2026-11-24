class AuthenticationError(Exception):
    """Проверка подлинности не пройдена: AAD, шифртекст или тег изменены."""
