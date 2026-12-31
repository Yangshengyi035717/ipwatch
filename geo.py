"""仅从本机 DB-IP City Lite 读取粗略网络归属地，结果不进入事件库或防护策略。"""
from datetime import datetime, timezone
from functools import lru_cache
from ipaddress import ip_address

try:
    import maxminddb
except ImportError:
    maxminddb=None


# Lite 版的省州和城市常只有英文。仅按国家和完整地名翻译，不推断缺失层级。
NAMES={
    'CN':{
        'Beijing':'北京','Shanghai':'上海','Tianjin':'天津','Chongqing':'重庆',
        'Anhui':'安徽','Fujian':'福建','Gansu':'甘肃','Guangdong':'广东','Guangxi':'广西',
        'Guizhou':'贵州','Hainan':'海南','Hebei':'河北','Heilongjiang':'黑龙江','Henan':'河南',
        'Hubei':'湖北','Hunan':'湖南','Inner Mongolia':'内蒙古','Jiangsu':'江苏','Jiangxi':'江西',
        'Jilin':'吉林','Liaoning':'辽宁','Ningxia':'宁夏','Qinghai':'青海','Shaanxi':'陕西',
        'Shandong':'山东','Shanxi':'山西','Sichuan':'四川','Tibet':'西藏','Xinjiang':'新疆',
        'Yunnan':'云南','Zhejiang':'浙江','Guangzhou':'广州','Shenzhen':'深圳','Hangzhou':'杭州',
        'Nanjing':'南京','Chengdu':'成都','Wuhan':'武汉','Changsha':'长沙',
        'Jinan':'济南','Qingdao':'青岛','Zhengzhou':'郑州','Hefei':'合肥','Xiamen':'厦门',
        'Ningbo':'宁波',"Xi'an":'西安','Dongguan':'东莞','Foshan':'佛山',
    },
    'US':{'Los Angeles':'洛杉矶','San Jose':'圣何塞',
          'San Francisco':'旧金山','New York':'纽约','Washington':'华盛顿','Seattle':'西雅图',
          'Dallas':'达拉斯','Chicago':'芝加哥'},
    'JP':{'Tokyo':'东京','Osaka':'大阪'},'SG':{'Singapore':'新加坡'},'HK':{'Hong Kong':'香港'},
    'KR':{'Seoul':'首尔'},'GB':{'London':'伦敦','England':'英格兰'},'DE':{'Frankfurt am Main':'美因河畔法兰克福'},
}
US_STATES={'California':'加利福尼亚州','Washington':'华盛顿州','Virginia':'弗吉尼亚州','Texas':'得克萨斯州',
           'New York':'纽约州','Illinois':'伊利诺伊州','Massachusetts':'马萨诸塞州'}
# 同名拼音必须结合省份，不确定时保留原名。
CN_CITIES={('江苏','Suzhou'):'苏州',('安徽','Suzhou'):'宿州',('福建','Fuzhou'):'福州',('江西','Fuzhou'):'抚州'}


def _name(part,translations):
    names=part.get('names') or {}
    english=names.get('en','').strip()
    name=names.get('zh-CN','').strip() or translations.get(english,english)
    return name[:96] if name.isprintable() else ''


class GeoLocator:
    def __init__(self,path):
        self.reader=None
        if maxminddb is None:
            return
        try:
            # 按需映射只读文件，不把整库载入 Python 堆。
            reader=maxminddb.open_database(str(path),mode=maxminddb.MODE_MMAP)
            meta=reader.metadata()
            if meta.database_type!='DBIP-City-Lite':
                reader.close()
                return
            self.month=datetime.fromtimestamp(meta.build_epoch,timezone.utc).strftime('%Y-%m')
            self.reader=reader
        except Exception as exc:
            # 可选数据源故障不能阻止面板启动；日志不输出路径、地址或原始记录。
            print('归属地库不可用',type(exc).__name__,flush=True)

    @lru_cache(maxsize=1024)
    def lookup(self,value):
        if value in ('desktop','local'):
            return {'status':'private'}
        try:
            addr=ip_address(value)
        except ValueError:
            return {'status':'unknown'}
        if addr.version==6 and addr.ipv4_mapped:
            addr=addr.ipv4_mapped
        if not addr.is_global or addr.is_multicast or addr.is_reserved:
            return {'status':'private'}
        if self.reader is None:
            return {'status':'unavailable'}
        try:
            entry=self.reader.get(str(addr)) or {}
            nation=entry.get('country') or {}
            code=nation.get('iso_code','')
            translate=NAMES.get(code,{})
            country=_name(nation,{}) or (code if code not in ('ZZ','XX') else '')
            regions=entry.get('subdivisions') or []
            region=_name(regions[0],US_STATES if code=='US' else translate) if regions else ''
            city=_name(entry.get('city') or {},translate)
            if code=='CN':
                city=CN_CITIES.get((region.removesuffix('省'),city),city)
            if not (country or region or city):
                return dict(status='unknown',month=self.month)
            return dict(status='ok',country=country,region=region,city=city,month=self.month)
        except Exception:
            # 单条坏记录不影响同页的其他 IP。
            return {'status':'unavailable'}
