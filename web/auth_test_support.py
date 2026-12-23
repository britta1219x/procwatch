"""Explicit authenticated fixture for legacy feature tests; never loaded by the service.

Authorization itself is tested via real Handler/login/cookies in test_auth.py.
"""
import server


class FeatureHandler(server.Handler):
    def ingest_authorized(self):
        self.ingest_token_id='fixture-token'
        return (self.headers.get('Authorization','')=='Bearer '+server.INGEST_TOKEN
                or self.headers.get('X-ProcWatch-Token','')==server.INGEST_TOKEN)

    def console_user(self):
        return {'username': 'fixture-admin', 'role': 'admin',
                'csrf': {'action': server.ACTION_CSRF, 'rule': server.RULE_CSRF,
                         'ai': server.AI_CSRF, 'logout': 'fixture-logout'}}
