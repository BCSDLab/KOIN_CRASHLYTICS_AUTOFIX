import json

import pytest

from test_profiles import STAGE, isolated


CONFIGURATION = '''
import base64
import json
import os
from pathlib import Path
from types import SimpleNamespace
from crashfix.stage import APP, PACKAGE, PROJECT, configuration

value = {
    'project_info': {'project_id': PROJECT, 'project_number': '121690764257'},
    'client': [{'client_info': {'mobilesdk_app_id': APP,
                              'android_client_info': {'package_name': PACKAGE}},
                'api_key': [{'current_key': 'unit-fixture-not-used-by-any-SDK'}]}],
}
case = os.environ['CASE']
if case == 'project':
    value['project_info']['project_id'] = 'kap-chat'
elif case == 'app':
    value['client'][0]['client_info']['mobilesdk_app_id'] = '1:999:android:other'
elif case == 'package':
    value['client'][0]['client_info']['android_client_info']['package_name'] = 'in.koreatech.koin'
content = json.dumps(value).encode()
class Session:
    def get(self, *args, **kwargs):
        return SimpleNamespace(status_code=200, json=lambda: {
            'configFileContents': base64.b64encode(content).decode()})
path = Path('google-services.json')
try:
    configuration(path, SimpleNamespace(project_id=PROJECT, app_id=APP), session=Session())
except ValueError:
    print(json.dumps({'written': path.exists(), 'refused': True}))
else:
    print(json.dumps({'written': path.exists(), 'refused': False,
                      'value': json.loads(path.read_text()), 'mode': path.stat().st_mode & 0o777}))
'''


def test_real_stage_configuration_is_written_without_service_credentials(tmp_path):
    result = isolated(CONFIGURATION, tmp_path, STAGE, extra={'CASE': 'valid'})
    assert result.returncode == 0, result.stderr
    actual = json.loads(result.stdout.splitlines()[-1])
    assert actual['written'] and not actual['refused'] and actual['mode'] == 0o600
    assert actual['value']['project_info']['project_id'] == 'kongjak-autofix-stage-a7c921'
    assert actual['value']['client'][0]['client_info']['android_client_info']['package_name'] == STAGE[2]
    assert 'private_key' not in json.dumps(actual['value'])


@pytest.mark.parametrize('case', ['project', 'app', 'package'])
def test_production_or_other_app_configuration_cannot_enter_stage_build(tmp_path, case):
    result = isolated(CONFIGURATION, tmp_path, STAGE, extra={'CASE': case})
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout.splitlines()[-1]) == {'written': False, 'refused': True}


def test_default_production_profile_refuses_all_stage_side_effects(tmp_path):
    result = isolated(CONFIGURATION, tmp_path, None, extra={'CASE': 'valid'})
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout.splitlines()[-1]) == {'written': False, 'refused': True}
