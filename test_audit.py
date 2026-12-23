import unittest,tempfile,httpx,asyncio,sys
from pathlib import Path
from unittest.mock import patch
import audit as a
from mcp import ClientSession,StdioServerParameters
from mcp.client.stdio import stdio_client

class TestAudit(unittest.TestCase):
    def test_scan(self):
        def respond(r):
            self.assertEqual(r.method,"GET")
            path=r.url.path.split("/_apis/")[1]
            if path.endswith("variablegroups"):
                return httpx.Response(200,json={"value":[{"name":a.GROUP,"id":5,"variables":{
                    "Nuget":{"value":r"C:\tools\nuget.exe"},"MsTest":{"isSecret":True,"value":"HIDDEN"},
                    "private":{"value":"OTHER"}}}]})
            if path.endswith("/definitions"):
                if path.startswith("release"): return httpx.Response(200,json={"value":[dict(id=3,name="CD")]})
                if r.url.params.get("continuationToken"): return httpx.Response(200,json={"value":[dict(id=2,name="Classic")]})
                return httpx.Response(200,json={"value":[dict(id=1,name="CI")]},headers={"x-ms-continuationtoken":"next"})
            if path.endswith("/1"): return httpx.Response(200,json={"process":{"yamlFilename":"ci.yml"},"repository":dict(id="repo",type="TfsGit",defaultBranch="refs/heads/main")})
            if path.endswith("/2"): return httpx.Response(200,json={"variableGroups":[{"id":5}],"process":{"task":{"definitionType":"metaTask","id":"abc"}}})
            if path.endswith("/abc"): return httpx.Response(200,json={"value":[{"inputs":{"command":"$(MsTest)"}}]})
            if path.endswith("/3"): return httpx.Response(200,json={"environments":[{"variableGroups":[5],"inputs":{"command":"$(MsBuild)"}}]})
            files={"/ci.yml":"steps:\n- template: folder/a.yml\n- template: x.yml@shared",
                   "/folder/a.yml":"variables:\n- group: Global Build Variables\nsteps:\n- template: b.yml",
                   "/folder/b.yml":r"steps: [{script: 'C:\tools\nuget.exe'}]"}
            return httpx.Response(200,json={"content":files[r.url.params["path"]]})
        with tempfile.TemporaryDirectory() as folder,patch.object(a,"HOME",Path(folder)),httpx.Client(transport=httpx.MockTransport(respond)) as c:
            result=a.run(c,a.PROJECT)
            report=Path(result["report"])
            body=report.read_text(encoding="utf-8-sig")
            self.assertEqual(body.count("group linked"),3)
            for term in ("literal value","MsBuild","taskGroup.abc","unresolved file","MsTest"):
                self.assertIn(term,body)
            for term in ("HIDDEN","OTHER"): self.assertNotIn(term,str(result)+body)
            self.assertEqual(a.report_page(report.name,contains="literal")["total"],1)
            with self.assertRaises(ValueError): a.report_page("../token")
    def test_patterns(self):
        for x in ["$(MsBuild)","$env:MSBUILD","%MSBUILD%","$MSBUILD","variables['MsBuild']"]:
            self.assertTrue(list(a.hits(x,{})))
        self.assertEqual(a.safe("=1"),"'=1")
    def test_protocol(self):
        async def test():
            async with stdio_client(StdioServerParameters(command=sys.executable,args=[a.__file__])) as (reader,writer):
                async with ClientSession(reader,writer) as session:
                    await session.initialize()
                    self.assertEqual({x.name for x in (await session.list_tools()).tools},{"report_page","check_connection","audit_pipelines"})
        asyncio.run(test())
