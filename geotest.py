"""仅使用合成记录测试离线归属地，不读取业务数据或连接外网。"""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from geo import GeoLocator


class GeoTest(unittest.TestCase):
    def setUp(self):
        folder=tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path=Path(folder.name)/'dbip-city-lite.mmdb'
        self.path.touch()
        provider=patch('geo.maxminddb')
        self.addCleanup(provider.stop)
        self.open=provider.start().open_database
        self.reader=self.open.return_value
        self.reader.metadata.return_value.database_type='DBIP-City-Lite'
        self.reader.metadata.return_value.build_epoch=1736942400  # 2025-01-15 UTC

    def test_localized_and_cached(self):
        self.reader.get.return_value={
            'country':{'names':{'zh-CN':'美国','en':'United States'}},
            'subdivisions':[{'names':{'en':'California'}}],
            'city':{'names':{'zh-CN':'洛杉矶','en':'Los Angeles'}}}
        locator=GeoLocator(self.path)
        result=locator.lookup('23.45.67.11')
        self.assertEqual(result['status'],'ok')
        self.assertEqual((result['country'],result['region'],result['city'],result['month']),
                         ('美国','California','洛杉矶','2025-01'))
        self.assertEqual(locator.lookup('23.45.67.11'),result)
        self.reader.get.assert_called_once_with('23.45.67.11')

    def test_partial_ipv6_and_no_match(self):
        self.reader.get.side_effect=[{'country':{'names':{'en':'Canada'}}},None]
        locator=GeoLocator(self.path)
        result=locator.lookup('2600::1')
        self.assertEqual((result['status'],result['country'],result['region'],result['city']),
                         ('ok','Canada','',''))
        self.assertEqual(locator.lookup('23.45.67.12')['status'],'unknown')

    def test_translation_requires_country_and_exact_match(self):
        self.reader.get.return_value={'country':{'iso_code':'CN','names':{'zh-CN':'中国'}},
            'subdivisions':[{'names':{'en':'Zhejiang'}}],'city':{'names':{'en':'Hangzhou'}}}
        locator=GeoLocator(self.path)
        entry=locator.lookup('23.45.67.16')
        self.assertEqual((entry['region'],entry['city']),('浙江','杭州'))
        self.reader.get.return_value['city']['names']['en']='Hangzhou (West)'
        self.assertEqual(locator.lookup('23.45.67.17')['city'],'Hangzhou (West)')

    def test_ambiguous_city(self):
        locator=GeoLocator(self.path)
        for i,(province,expected) in enumerate([('Anhui','宿州'),('Jiangsu','苏州'),('','Suzhou')]):
            self.reader.get.return_value={'country':{'iso_code':'CN'},'city':{'names':{'en':'Suzhou'}},
                'subdivisions':[{'names':{'en':province}}]}
            self.assertEqual(locator.lookup('23.45.67.'+str(30+i))['city'],expected)

    def test_skip_non_public(self):
        locator=GeoLocator(self.path)
        for ip in ('desktop','local','127.0.0.1','10.1.2.3','192.0.2.1','::1','2001:db8::1'):
            self.assertEqual(locator.lookup(ip)['status'],'private',ip)
        for ip in ('','not-an-ip'):
            self.assertEqual(locator.lookup(ip)['status'],'unknown',ip)
        self.reader.get.assert_not_called()

    def test_unavailable(self):
        self.reader.metadata.return_value.database_type='Other'
        self.assertEqual(GeoLocator(self.path).lookup('23.45.67.13')['status'],'unavailable')
        self.reader.metadata.return_value.database_type='DBIP-City-Lite'
        with patch('geo.maxminddb',None):
            self.assertEqual(GeoLocator(self.path).lookup('23.45.67.13')['status'],'unavailable')
        self.reader.get.side_effect=OSError('模拟读取错误')
        self.assertEqual(GeoLocator(self.path).lookup('23.45.67.14')['status'],'unavailable')
        self.open.side_effect=FileNotFoundError()
        self.assertEqual(GeoLocator(self.path).lookup('23.45.67.15')['status'],'unavailable')


if __name__=='__main__':
    unittest.main()
