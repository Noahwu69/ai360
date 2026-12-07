"""TXT/CSV/TSV 共用同一个附件信封校验实现。"""
import base64

import pytest

import m2_attachment_envelope
import m2_csv_attachment
import m2_text_attachment
import m2_tsv_attachment


def test_formats_share_one_implementation():
    assert m2_csv_attachment._decode_contact_attachment is m2_attachment_envelope.decode_text_attachment
    assert m2_tsv_attachment._decode_contact_attachment is m2_attachment_envelope.decode_text_attachment


def test_encoded_limit_matches_raw_limit():
    assert len(base64.b64encode(b'x' * m2_attachment_envelope.MAX_RAW_BYTES)) == \
        m2_attachment_envelope.MAX_ENCODED_LENGTH


@pytest.mark.parametrize('parse, name', [
    (m2_text_attachment.parse_attachment, 'n.txt'),
    (m2_csv_attachment.parse_csv_attachment, 'n.csv'),
    (m2_tsv_attachment.parse_tsv_attachment, 'n.tsv'),
])
def test_same_envelope_errors_for_every_format(parse, name):
    with pytest.raises(ValueError, match='^invalid filename$'):
        parse('../' + name, 'b2s=')
    with pytest.raises(ValueError, match='^invalid content$'):
        parse(name, 'b2s')  # 缺少填充的非规范 base64
    with pytest.raises(ValueError, match='^invalid content$'):
        parse(name, base64.b64encode(b'\xef\xbb\xbfphone\n1\n').decode('ascii'))
