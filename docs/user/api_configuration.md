# Cấu hình AI API — Basic trước, Advanced khi cần

## Basic Settings

ProviderName là nhãn; APIProtocol chọn ChatCompletionsAPI hoặcResponsesAPI đúngtài liệuprovider. APIBaseURL là prefix, thườngkếtthúc/v1; appkhôngthêm/v1mùquáng. APIKey làbearertokendo bạnnhập, mặcđịnhche và cóShow/Hide. ModelID cóthểnhậptay; FetchModels khôngxóaIDhiệncókhi lỗi. RememberAPIkeysecurely dùngWindowsCredentialManager hoặcsessionfallbackđượcbáorõ.

SaveSettings khônggọiAPI. FetchModels gọiGETcatalogđãpreview; danh sáchmodelkhôngchứngminhquyềninference. TestConnection gửimộtinferencevănbảnnhỏđúngprotocol/model/endpoint; kếtquảchỉxácnhậntextresponsehoànchỉnh, khôngtựchứngminhstructuredJSON. AnalyzeNetworkvalidatestructuredoutputriêng.

## Ví dụ cấu hình Xingchi do người dùng cung cấp

| Trường | Giá trị |
|---|---|
| ProviderName | Xingchi API |
| APIProtocol | Responses API |
| BaseURL | https://api.xingchiapi.com/v1 |
| ModelCatalogURL (Advanced) | https://api.xingchiapi.com/v1/models |
| ModelID | gpt-6.1-sol |
| APIKey | Bearertoken do bạnnhập; không có keythật trongrepository |
| TokenParameter | KhôngápdụngchoResponses;requestdùngmax_output_tokens |
| ResponseFormat | Bắtđầuprompt-only; chỉbậtjson_object/json_schemanếuprovider/modelhỗtrợ |
| SendTemperature | Tắtnếuchưaxácnhậnmodelhỗtrợ |
| Streaming | Mặcđịnhtắt; chỉbậtnếuproviderhỗtrợ/đòihỏiSSE |

Đây là **customprovider**, khôngkhẳngđịnhmodeltrênlàmodelchínhthứcOpenAI. Chưa cólivetestthànhcôngvớiXingchi vìkhôngcócredentialđượcủyquyền. Homepage côngkhaitruycậpđượcnhưngkhôngcótechnicalcontract/quyềnclientđủrõđểxácnhậnproviderbắtstreaminghoặcheaderđặcthù.

Nếuproviderđòi `x-openai-actor-authorization` hoặcclientidentityheader, chỉthêmkhiprovidercho phép ứngdụngcủabạnsửdụng. KhônggiảmạoCodex/khôngbypassaccesscontrol. ImportTOML cóthểpreviewheaderđãmasknhưng**khôngtựchophépgửiheader**; cầncheckboxxácnhậnquyềnriêng. KhôngtựsaocheptoànbộheadersCodex.

## Import TOML

NhấnImportConfiguration, chủđộngchọnfile; chọnprovidertrongcomboboxnếunhiềubảng. Appchỉđọcmodel_provider/modelvàname/base_url/model_catalog_url/wire_api/experimental_bearer_token/http_headerscủaproviderđãchọn. Bỏquaweb_search/features/sandbox/review_model. KhôngthựcthiTOML, khôngsửafilegốc, khôngtựtìmsecretsngoàiworkspace.

Previewkey/headerluônmask; Confirmchỉđưavàoform. Kiểmtralạiprotocol/headerpermission, SaveSettingsrồiTestConnection. HeadersecretđượcgiữgiốngAPIkey,SQLitechỉlưutênheader/capabilities.

## Advanced Settings và an toàn request

- Timeout1–180s; timeoutcóthểxảyrasaukhiserverđãxửlý/tínhphí. Kiểmtrausage trướcRetry.
- Responses dùnginstructions+input,max_output_tokens,text.format;Chatdùngmessages,max_tokenshoặcmax_completion_tokensvàresponse_formatkhiđượchỗtrợ. Khôngdùngchungbody.
- StreamingSSEtùychọn; incomplete/refusal/failed khônglàthànhcông. Khôngtựđổiprotocol/streaming.
- RetrychỉchoGETcatalog(tốiđa1), **khôngautomaticretryinference**. MộtAnalyzeAIđượcconfirmchỉtạo1POST.
- CustomCatalogkhácoriginphảixácnhậnđúngURLtrướckhigửicredentials. Redirectbịchặn; TLSverificationkhôngtắt.
- JSONtrongmộtcodefenceđầyđủđượcparse, nhưngJSONcụt/ngoàischema/IDbịa/mâu thuẫnrulesbịreject. KhôngdùngAItextlàevidence.

Lỗi401:APIKey;403:permission/clientrestrictions;404:Protocol/BaseURL/ModelID;400/422:parametercapabilities;429:rate/quota;5xx:server;TLS:certificate/trust;timeout/connection:kiểmtrakếtnối. UIhiểnthịdiagnosticcụthể, khôngechokey/rawerrorchứasecrets.
