import io
import zipfile

import pytest

from crashfix.distribution import ApkUnavailable, DistributionError, download_apk


APP = "1:123:android:abc"
URL = "https://firebaseappdistribution.googleapis.com/app-binary-downloads/original?token=private-signed-token"
EVENT = {"version": {"displayVersion": "5.2.5", "buildVersion": "238"}}


def archive(manifest="AndroidManifest.xml"):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as value:
        value.writestr(manifest, b"binary-manifest")
    return output.getvalue()


def release(**changes):
    return {"name": f"projects/123/apps/{APP}/releases/original", "displayVersion": "5.2.5",
            "buildVersion": "238", "binaryDownloadUri": URL, **changes}


class Response:
    def __init__(self, data=None, content=b"", status=200, headers=None):
        self.data, self.content, self.status_code = data, content, status
        self.headers = headers or {}
    def json(self): return self.data
    def __enter__(self): return self
    def __exit__(self, *args): pass
    def iter_content(self, size): yield self.content


class Session:
    def __init__(self, *responses): self.responses, self.calls = list(responses), []
    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return self.responses.pop(0)


def test_download_uses_exact_build_not_latest_or_other_app_binary(tmp_path):
    api = Session(Response({"releases": [release(buildVersion="239")], "nextPageToken": "next"}),
                  Response({"releases": [release()]}))
    binary = archive()
    downloader = Session(Response(content=binary))
    destination = tmp_path / "original.apk"
    result = download_apk(api, APP, EVENT, destination, download_session=downloader)
    assert destination.read_bytes() == binary and result["original_apk"] is True
    assert result["displayVersion"] == "5.2.5" and result["buildVersion"] == "238"
    assert api.calls[1][1]["params"]["pageToken"] == "next"
    assert downloader.calls == [(URL, {"stream": True, "allow_redirects": False, "timeout": 120})]


def test_no_matching_build_does_not_download_a_different_version(tmp_path):
    api = Session(Response({"releases": [release(displayVersion="5.2.6"), release(buildVersion="239")]}))
    downloader = Session()
    with pytest.raises(ApkUnavailable, match="matches"):
        download_apk(api, APP, EVENT, tmp_path / "app.apk", download_session=downloader)
    assert downloader.calls == []


def test_aab_is_not_silently_rebuilt_signed_and_claimed_as_original(tmp_path):
    api = Session(Response({"releases": [release()]}))
    downloader = Session(Response(content=archive("base/manifest/AndroidManifest.xml")))
    with pytest.raises(ApkUnavailable, match="AAB"):
        download_apk(api, APP, EVENT, tmp_path / "app.apk", download_session=downloader)
    assert not (tmp_path / "app.apk").exists()


@pytest.mark.parametrize("target", ["http://storage.googleapis.com/app", "https://evil.example/app",
                                    "https://storage.googleapis.com.evil.example/app", "http://169.254.169.254/latest"])
def test_signed_download_redirect_cannot_reach_untrusted_or_metadata_host(tmp_path, target):
    api = Session(Response({"releases": [release()]}))
    downloader = Session(Response(status=302, headers={"Location": target}))
    with pytest.raises(DistributionError, match="Untrusted"):
        download_apk(api, APP, EVENT, tmp_path / "app.apk", download_session=downloader)
    assert len(downloader.calls) == 1


def test_api_denial_is_not_converted_to_no_original_binary(tmp_path):
    with pytest.raises(DistributionError, match="HTTP 403"):
        download_apk(Session(Response(status=403)), APP, EVENT, tmp_path / "app.apk")


def test_transport_exception_does_not_expose_signed_download_token(tmp_path):
    class Broken:
        def get(self, *args, **kwargs):
            raise RuntimeError("Network failed: " + URL)
    with pytest.raises(DistributionError) as caught:
        download_apk(Session(Response({"releases": [release()]})), APP, EVENT, tmp_path / "app.apk", download_session=Broken())
    assert "private-signed-token" not in str(caught.value) and caught.value.__suppress_context__


def test_repeated_pagination_token_fails_instead_of_downloading_newest_build(tmp_path):
    api = Session(Response({"releases": [], "nextPageToken": "same"}), Response({"releases": [], "nextPageToken": "same"}))
    with pytest.raises(DistributionError, match="repeated"):
        download_apk(api, APP, EVENT, tmp_path / "app.apk")


def test_missing_build_cannot_select_arbitrary_binary_of_same_display_version(tmp_path):
    with pytest.raises(ApkUnavailable, match="build code"):
        download_apk(Session(), APP, {"version": {"displayVersion": "5.2.5"}}, tmp_path / "app.apk")
