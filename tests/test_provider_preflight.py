import json
import os
import ssl
import unittest
from unittest.mock import patch
from benchmark.provider_preflight import inspect, curl_status, free_text_models, discover_openrouter


class PreflightTest(unittest.TestCase):
    def setUp(self):
        env = patch.dict(os.environ, {'OPENROUTER_API_KEY': 'fixture-secret', 'GROQ_API_KEY': 'fixture-secret', 'GEMINI_API_KEY': 'fixture-secret'}, clear=True)
        env.start()
        self.addCleanup(env.stop)
        p = patch('benchmark.provider_preflight.http.client.HTTPSConnection')
        self.conn = p.start()
        self.addCleanup(p.stop)
        self.reply = self.conn.return_value.getresponse.return_value
        self.reply.status = 200

    def test_openrouter_metadata_redacted(self):
        self.reply.read.return_value = json.dumps({'data': {'is_free_tier': True, 'usage': 0, 'label': 'fixture-secret'}}).encode()
        result = inspect('OpenRouter')
        self.assertTrue(result['is_free_tier'])
        self.assertNotIn('fixture-secret', json.dumps(result))
        self.assertEqual(self.conn.return_value.request.call_args.args, ('GET', '/api/v1/key'))

    def test_model_metadata(self):
        self.reply.read.return_value = b'{"data":[{"id":"qwen/example"}]}'
        self.assertEqual(inspect('Groq')['listed_models'], ['qwen/example'])
        self.reply.read.return_value = b'{"models":[{"name":"models/gemini-example"}]}'
        self.assertEqual(inspect('Gemini')['listed_models'], ['models/gemini-example'])
        self.assertEqual(self.conn.return_value.request.call_args.kwargs['headers']['x-goog-api-key'], 'fixture-secret')

    def test_http_error_no_retry(self):
        self.reply.status = 401
        with patch('benchmark.provider_preflight.curl_status') as curl:
            self.assertEqual(inspect('OpenRouter'), {'status': 'http_error', 'http_status': 401})
            curl.assert_not_called()

    def test_tls_distinguished(self):
        self.conn.return_value.request.side_effect = ssl.SSLCertVerificationError('fixture-secret')
        with patch('benchmark.provider_preflight.curl_status', return_value={'curl_exit': 0, 'curl_http_status': 200}):
            self.assertEqual(inspect('OpenRouter'), {'status': 'tls_certificate_verification_failed', 'curl_exit': 0, 'curl_http_status': 200})

    def test_curl_no_key_argument_or_disabled_tls(self):
        with patch('benchmark.provider_preflight.subprocess.run') as run:
            run.return_value.returncode = 0
            run.return_value.stdout = b'200'
            self.assertEqual(curl_status('openrouter.ai', '/api/v1/key', 'Authorization', 'Bearer fixture-secret')['curl_http_status'], 200)
            args = run.call_args.args[0]
            self.assertNotIn('fixture-secret', ' '.join(args))
            self.assertNotIn('-k', args)
            self.assertNotIn('--location', args)
            self.assertIn(b'fixture-secret', run.call_args.kwargs['input'])
            self.assertNotIn('OPENROUTER_API_KEY', run.call_args.kwargs['env'])

    def test_invalid_key_and_response(self):
        with patch.dict(os.environ, {'OPENROUTER_API_KEY': 'bad\nkey'}):
            self.assertEqual(inspect('OpenRouter')['status'], 'key_format_invalid')
            self.conn.assert_not_called()
        self.reply.read.return_value = b'not json'
        self.assertEqual(inspect('OpenRouter')['status'], 'response_invalid')

    def test_alibaba_workspace_required_no_network(self):
        with patch.dict(os.environ, {'DASHSCOPE_API_KEY': 'fixture-alibaba'}):
            self.assertEqual(inspect('Alibaba')['status'], 'workspace_id_required')
            self.conn.assert_not_called()
            os.environ['APPSEC_ALIBABA_WORKSPACE_ID'] = 'bad.example.org'
            self.assertEqual(inspect('Alibaba')['status'], 'workspace_id_invalid')
            self.conn.assert_not_called()

    def test_alibaba_metadata_only(self):
        with patch.dict(os.environ, {'DASHSCOPE_API_KEY': 'fixture-alibaba',
                                    'APPSEC_ALIBABA_WORKSPACE_ID': 'llm-fixture'}):
            self.reply.read.return_value = b'{"success":true,"output":{"total":2,"models":[{"model":"qwen-example"}]}}'
            result = inspect('Alibaba')
            self.assertEqual(result['status'], 'metadata_ok')
            self.assertEqual(result['listed_models'], ['qwen-example'])
            self.assertTrue(result['more_models'])
            self.assertEqual(result['generation'], 'disabled_pending_verified_free_quota')
            self.conn.assert_called_once_with('llm-fixture.ap-southeast-1.maas.aliyuncs.com', timeout=15)
            self.assertEqual(self.conn.return_value.request.call_args.args,
                             ('GET', '/api/v1/models?providers=qwen&page_no=1&page_size=20'))
            self.assertNotIn('fixture-alibaba', json.dumps(result))

    def test_free_catalog_filters_paid_unknown_and_non_text(self):
        base = {'id': 'org/model:free', 'pricing': {'prompt': '0', 'completion': '0', 'request': '0'},
                'architecture': {'input_modalities': ['text'], 'output_modalities': ['text']},
                'supported_parameters': ['tools', 'response_format']}
        rows = [base, dict(base, id='org/paid'), dict(base, id='org/unknown:free', pricing={'prompt': '0'}),
                dict(base, id='org/charge:free', pricing={'prompt': '0', 'completion': '0', 'request': '0.01'}),
                dict(base, id='org/image:free', architecture={'input_modalities': ['text'], 'output_modalities': ['image']}),
                dict(base, id='org/invalid:free', pricing={'prompt': 'NaN', 'completion': '0'})]
        self.assertEqual(free_text_models({'data': rows}), [
            {'id': 'org/model:free', 'tools': True, 'structured_outputs': False, 'response_format': True}])

    def test_public_catalog_never_sends_key(self):
        self.reply.read.return_value = b'{"data":[]}'
        result = discover_openrouter()
        self.assertEqual(result['free_text_model_count'], 0)
        self.assertFalse(result['inference_verified'])
        self.assertEqual(self.conn.return_value.request.call_args.args, ('GET', '/api/v1/models'))
        self.assertEqual(self.conn.return_value.request.call_args.kwargs['headers'], {'Accept': 'application/json'})
