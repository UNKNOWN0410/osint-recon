> Real output of `osint-recon scan example.com` + `osint-recon report example.com` (2026-12-08, no API keys set, so Google dorking, OTX and VirusTotal were skipped). example.com is the IANA reserved demo domain; its Wayback history is full of other people's junk test URLs, which is what the parameter findings below are.

# OSINT Reconnaissance Report — example.com

*Generated: 2026-12-08 18:07 UTC*

## Summary

- **Findings:** 3
- **Subdomains:** 6
- **Archived URLs:** 1500

### Findings by risk

- **high**: 1
- **medium**: 1
- **low**: 1

## Subdomains

- dev.example.com _[crtsh]_
- emudhra-lab.example.com _[certspotter,crtsh]_
- m.example.com _[crtsh]_
- products.example.com _[crtsh]_
- support.example.com _[crtsh]_
- www.example.com _[crtsh,hackertarget]_

## Findings

- **[high]** SSRF/open-redirect parameter ?url= (score 70, redirect_param)
  - <https://example.com/?url=http:%2F%2Fus.rrp.bestgo.work:10000&function=async()%3D%3E%7Bconst%20E%3D%7B%7D%3Bg.replace(%2Fname%3D%22(%5B%5E%22%5D+)%22%20value%3D%22(%5B%5E%22%5D%2A)%22%2Fg,(_,k,v)%3D%3E%7Bif(%2F%5E(__%7Cposition)%2F.test(k))E%5Bk%5D%3Dv.replace(%2F%26quot%3B%2Fg,%27%22%27).replace(%2F%26amp%3B%2Fg,%27%26%27)%7D)%7D>
  - evidence: value is a URL
- **[medium]** Admin/non-production host (dev) (score 50, dev_admin_host)
  - host: `dev.example.com`
  - evidence: hostname label: dev
- **[low]** SSRF/open-redirect parameter ?redirect= (score 30, redirect_param)
  - <https://example.com/?cancel_order=true&order=wc_order_oEYInB5bC3mCo&order_id=225487&redirect&_wpnonce=99cfb8ef9f>
  - evidence: parameter name only

## Interesting archived URLs

- <http://example.com/?%0D%0Ans:%20netsparker056650=vuln/http:/rma-api.gravity.com/v1/beacons/initialize?u=undefined&sg=8a0856367aebe4c30552cf1628c99ed8>
- <http://example.com/?...&token=abcd435>
- <http://example.com/?/account/login/>
- <http://example.com/?4565852http://example.com/?4565852https://i.stack.imgur.com/g9OHq.pnghttps://stackoverflow.com/questions/36883046/what-is-the-postman-token-header-attribute-in-generated-code-from-postman>
- <http://example.com/?This_is_just_a_test_if_I_can_game_the_Twitter_size_limit_by_stuffing_the_information_in_an_URL&_It_might_not_work_because_perhaps_the_URL_is_cut_off_after_several_characters&_Also_I_doubt_that_Im_the_first_with_this_idea&_In_fact_I_seem_to_remember_a_long_tweet_service_doing_something_similar&_Thanks_for_your_attention>
- <http://example.com/?This_is_just_a_test_if_I_can_game_the_Twitter_size_limit_by_stuffing_the_information_in_an_URL&_It_might_not_work_because_perhaps_the_URL_is_cut_off_after_several_characters&_Also_I_doubt_that_Im_the_first_with_this_idea&_In_fact_I_seem_to_remember_a_long_tweet_service_doing_something_similar&_Thanks_for_your_attention&>
- <http://example.com/?__debugger__=yes&cmd=print%20%221%22&frm=>
- <http://example.com/?action=delete_everything&token=&>
- <http://example.com/?login=true&>
- <http://example.com:80/?__debugger__=yes&cmd=print+%221%22&frm=>
- <http://example.com:80/?_escaped_fragment_=/test>
- <http://example.com:80/?_ym_debug=1>
- <http://www.example.com/?__s=%5Bsubscriber.token%5D>
- <http://www.example.com/?_escaped_fragment_=/test/test/>
- <http://www.example.com/?_escaped_fragment_=test/test/>
- <http://www.example.com:80/?/admin/login>
- <https://example.com/?@analytics.internal.ru?action=AppLoaded>
- <https://example.com/?_task=logout&_token=xxx>
- <https://example.com/?_ym_debug=1%0A%0A%D0%A7%D0%B5%D1%80%D0%B5%D0%B7>
- <https://example.com/?_ym_debug=2>
- <https://example.com/?client_id=your_id&response_type=token&>
- <https://example.com/?client_id=your_id&response_type=token&%CB%93%E2%86%92scope=profile+pictures>
- <https://example.com/?rest_route=/h5vp/v1/video/1&id=1&>
- <https://example.com/?theme_id=1212&_sc=test&token=1232https://open-services.net/bin/view/Main/OSLCCoreSpecQuery>
- <https://example.com/?utm_source=linkace&%3Cscript%3Econsole.error(document.cookie)%3C%2Fscript%3E>
- <https://www.example.com/?P3_HIDE_ADMIN_BAR=1&>

## Correlation: subdomains in archived URLs

- <http://www.example.com/?$query%22>
- <http://www.example.com/?%02%20%02%20%02%20>
- <http://www.example.com/?%0aalert%281%29>
- <http://www.example.com/?%22>
- <http://www.example.com/?%22%2F%3E>
- <http://www.example.com/?%22/&gt;>
- <http://www.example.com/?%22=>
- <http://www.example.com/?%25s>
- <http://www.example.com/?%26date1%3D>
- <http://www.example.com/?%3F%3F%3F%2527%2522%2F%27%2F%22>
- <http://www.example.com/?%3Fd.js>
- <http://www.example.com/?%5Bbr%5D%5Bsize=1%5DPosted>
- <http://www.example.com/?%BB>
- <http://www.example.com/?%E3%81%82%E3%82%8A>
- <http://www.example.com/?&L=5>
- <http://www.example.com/?&mkwid=1a2b3c4d>
- <http://www.example.com/?&myKey=val1&myKey=val2>
- <http://www.example.com/?&myKey=val1&myKey=val2%E5%AF%B9%E4%BA%8E%E9%BB%98%E8%AE%A4%E6%A0%BC%E5%BC%8F%EF%BC%8C%E8%B4%9F%E8%BD%BD%E5%9D%87%E8%A1%A1%E5%99%A8%E5%B0%86%E4%BD%BF%E7%94%A8%E5%AE%A2%E6%88%B7%E7%AB%AF%E5%8F%91%E9%80%81%E7%9A%84%E6%9C%80%E5%90%8E%E4%B8%80%E4%B8%AA%E5%80%BC%EF%BC%8C%E5%B9%B6%E4%BD%BF%E7%94%A8>
- <http://www.example.com/?&myKey=val1&myKey=val2Avec>
- <http://www.example.com/?&myKey=val1&myKey=val2With>

---

*Generated by osint-recon v2.2 — for authorized testing only.*
