"""Read-only provider connectivity checks. Never sends inference requests."""
import http.client
import json
import math
import os
import re
import socket
import ssl
import subprocess
from decimal import Decimal, InvalidOperation

PROVIDERS = {
    'OpenRouter': ('OPENROUTER_API_KEY', 'openrouter.ai', '/api/v1/key', 'Authorization', 'Bearer '),
    'Gemini': ('GEMINI_API_KEY', 'generativelanguage.googleapis.com', '/v1beta/models', 'x-goog-api-key', ''),
    'Groq': ('GROQ_API_KEY', 'api.groq.com', '/openai/v1/models', 'Authorization', 'Bearer '),
}


def curl_status(host, path, header, value):
    # Header is sent over stdin, not a command argument. No redirects or TLS bypass.
    env = {k: v for k, v in os.environ.items() if k not in
           {p[0] for p in PROVIDERS.values()} | {'DASHSCOPE_API_KEY', 'GOOGLE_API_KEY'}}
    try:
        run = subprocess.run(['curl', '-q', '--silent', '--show-error', '--max-time', '15',
                              '--proto', '=https', '--header', '@-', '--output', os.devnull,
                              '--write-out', '%{http_code}', 'https://' + host + path],
                             input=(header + ': ' + value + '\n').encode(),
                             capture_output=True, timeout=20, env=env)
        return {'curl_exit': run.returncode, 'curl_http_status': int(run.stdout)
                if re.fullmatch(rb'[0-9]{3}', run.stdout) else None}
    except (OSError, subprocess.TimeoutExpired):
        return {'curl_status': 'unavailable'}


def inspect(provider):
    if provider == 'Alibaba':
        variable, header, prefix = 'DASHSCOPE_API_KEY', 'Authorization', 'Bearer '
        workspace = os.getenv('APPSEC_ALIBABA_WORKSPACE_ID', '')
        if not os.getenv(variable):
            return {'status': 'key_missing'}
        if not workspace:
            return {'status': 'workspace_id_required'}
        if not re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?', workspace):
            return {'status': 'workspace_id_invalid'}
        host = workspace + '.ap-southeast-1.maas.aliyuncs.com'
        path = '/api/v1/models?providers=qwen&page_no=1&page_size=20'
    else:
        variable, host, path, header, prefix = PROVIDERS[provider]
    key = os.getenv(variable, '')
    if not key:
        return {'status': 'key_missing'}
    if not re.fullmatch(r'[!-~]{1,4096}', key):
        return {'status': 'key_format_invalid'}
    value = prefix + key
    conn = None
    try:
        conn = http.client.HTTPSConnection(host, timeout=15)
        conn.request('GET', path, headers={header: value, 'Accept': 'application/json'})
        response = conn.getresponse()
        if response.status != 200:
            return {'status': 'http_error', 'http_status': response.status}
        raw = response.read(1024*1024+1)
        if len(raw) > 1024*1024:
            return {'status': 'response_too_large', 'http_status': 200}
        doc = json.loads(raw)
        if not isinstance(doc, dict):
            raise ValueError('Invalid metadata')
        result = {'status': 'metadata_ok', 'http_status': 200}
        if provider == 'OpenRouter':
            data = doc['data']
            if not isinstance(data, dict) or type(data.get('is_free_tier')) is not bool:
                raise ValueError('Invalid key metadata')
            result['is_free_tier'] = data['is_free_tier']
            for field in ('usage', 'usage_daily', 'limit', 'limit_remaining'):
                val = data.get(field)
                if val is None or (type(val) in (int, float) and math.isfinite(val)):
                    result[field] = val
        elif provider == 'Alibaba':
            if doc.get('success') is not True:
                return {'status': 'metadata_rejected', 'http_status': 200}
            data = doc['output']
            models = data['models']
            if not isinstance(models, list) or type(data.get('total')) is not int or data['total'] < len(models):
                raise ValueError('Invalid Alibaba model metadata')
            names = [row['model'] for row in models if isinstance(row, dict) and
                     isinstance(row.get('model'), str) and re.fullmatch(r'[A-Za-z0-9_./:-]{1,160}', row['model'])]
            result.update(listed_models=sorted(set(names))[:50],
                          more_models=data['total'] > len(models),
                          generation='disabled_pending_verified_free_quota')
        else:
            models = doc['models' if provider == 'Gemini' else 'data']
            if not isinstance(models, list):
                raise ValueError('Invalid model metadata')
            field = 'name' if provider == 'Gemini' else 'id'
            names = [row[field] for row in models if isinstance(row, dict) and
                     isinstance(row.get(field), str) and re.fullmatch(r'[A-Za-z0-9_./:-]{1,160}', row[field])]
            result['listed_models'] = sorted(set(names))[:50]
            result['more_models'] = len(set(names)) > 50 or bool(doc.get('nextPageToken'))
        return result
    except ssl.SSLCertVerificationError:
        reason = 'tls_certificate_verification_failed'
    except ssl.SSLError:
        reason = 'tls_error'
    except socket.gaierror:
        reason = 'dns_failed'
    except TimeoutError:
        reason = 'timeout'
    except (OSError, http.client.HTTPException):
        reason = 'connection_failed'
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError, OverflowError):
        return {'status': 'response_invalid', 'http_status': 200}
    finally:
        if conn is not None:
            conn.close()
    return {'status': reason, **curl_status(host, path, header, value)}


def free_text_models(doc):
    """Discover explicit free text variants; catalog is not inference eligibility proof."""
    if not isinstance(doc, dict) or not isinstance(doc.get('data'), list):
        raise ValueError('Invalid model catalog')
    rows = doc['data']
    if len(rows) > 10000:
        raise ValueError('Catalog exceeds limit')
    found = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        name = row.get('id')
        if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9._-]+/[A-Za-z0-9._-]+:free', name):
            continue
        architecture, pricing = row.get('architecture'), row.get('pricing')
        if not isinstance(architecture, dict) or not isinstance(pricing, dict):
            continue
        inputs, outputs = architecture.get('input_modalities'), architecture.get('output_modalities')
        if not isinstance(inputs, list) or not isinstance(outputs, list) or 'text' not in inputs or 'text' not in outputs:
            continue
        # Fail closed for missing token prices, and any reported nonzero charge.
        if not {'prompt', 'completion'} <= pricing.keys():
            continue
        try:
            if not all(type(value) in (str, int, float) and Decimal(str(value)).is_finite()
                       and Decimal(str(value)) == 0 for value in pricing.values()):
                continue
        except (InvalidOperation, ValueError):
            continue
        params = row.get('supported_parameters', [])
        params = params if isinstance(params, list) else []
        found[name] = {'id': name, 'tools': 'tools' in params,
                       'structured_outputs': 'structured_outputs' in params,
                       'response_format': 'response_format' in params}
    return [found[name] for name in sorted(found)]


def discover_openrouter():
    # Public catalog only: no credential, no inference, no redirects.
    conn = None
    try:
        conn = http.client.HTTPSConnection('openrouter.ai', timeout=20)
        conn.request('GET', '/api/v1/models', headers={'Accept': 'application/json'})
        response = conn.getresponse()
        if response.status != 200:
            return {'status': 'http_error', 'http_status': response.status}
        raw = response.read(8*1024*1024+1)
        if len(raw) > 8*1024*1024:
            return {'status': 'response_too_large'}
        models = free_text_models(json.loads(raw))
        return {'status': 'catalog_ok', 'free_text_model_count': len(models),
                'listed_models': [m['id'] for m in models], 'capabilities': models,
                'inference_verified': False}
    except (OSError, http.client.HTTPException, ValueError, TypeError, RecursionError):
        return {'status': 'catalog_unavailable_or_invalid'}
    finally:
        if conn is not None:
            conn.close()


if __name__ == '__main__':
    providers = {name: inspect(name) for name in (*PROVIDERS, 'Alibaba')}
    providers['OpenRouter']['free_catalog'] = discover_openrouter()
    print(json.dumps({'inference_requests': 0, 'providers': providers}, indent=2))
