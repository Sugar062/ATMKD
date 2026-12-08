# AI Integration V2 — contract và kiểm chứng

## Hai giao thức

ProviderSettings.api_protocol chọn chat_completions hoặcresponses. OpenAICompatiblegiữHTTP/error/cost/privacyboundarychung, gọiadapterriêngđểbuild/extract. KhôngfallbacksaumộtPOSTđãgửi.

| Nội dung | Chat | Responses |
|---|---|---|
| Endpoint | /chat/completions dưới prefix | /responses dưới prefix |
| Instructions/input | messages system/user | instructions + input user/input_text |
| Tokenlimit | omit/max_tokens/max_completion_tokens | max_output_tokens |
| Structuredoutput | response_format | text.format |
| Extraction | choices[0].message.content | duyệtmọimessageassistant/output_text,bỏreasoning |
| Terminal | finish_reason length/refusal bịreject | completed mớiđọc;failed/incomplete/refusal bịreject |

EndpointbuildernhậnbaseprefixhoặcinferenceURLđãpaste,khôngnhânđôiresponses;versionprefixlặpbịreject. Khôngtựthêm/v1vàoprefixcustom. Authorizationbearer,customheadersđượcreview;khônggiảmạoUser-AgenthoặcthayHost/Auth. TLSverificationmặcđịnhurllib,NoRedirectchặncredentialforward.

## SSE, models và configuration

Streamingoffmặcđịnh;SSEđượcbậtchủđộngtheoprovider. Bound2MB/vàtimeout,requireterminalcompleted/[DONE]đúngprotocol;khôngdùngpartialdeltalàsuccess. Khôngdefaultmọiproviderstream.

FetchModelsGETdata[].id;customcatalogkhácoriginphảiconfirmđúngURL. Empty/errorgiữModelIDhiệntại. InferencevẫncầnTestConnectionriêng. Inferencekhôngretrytựđộng;kểcảretries=1chỉápdụngGETcatalog.

TOMLtomllib64KB,chỉfilengườidùngchọn;multproviderselection/maskedpreview;ignoredunrelatedfields. Headersecrets/sessionkeykhôngvàosettingsJSON;SQLitechỉlưutênheader/ack. Đổioriginđòikeytươngứng;khôngtựcopyheadersCodex. Providerpermissionsphảidogười dùngxácnhận.

## Analysis contract

Prompt2.0yêucầutiếngAnhdễhiểu,summary/strengths/risks/improvements/missing/actions/limitationsvàIDarrays. PayloadbỏSSID/BSSID/MAC/IP/hostname/rawPCAP/notes/secrets. Requestconfirmationgắnhashpayload. JSONcodefenceđầyđủđượcchấpnhận;khôngsalvageJSONcụt. Schema/additionalproperties/IDs/status/categorychecks;AIkhôngsửaassessmentrules.

Errorsphânloại401/403/404endpoint/model/400params/429ratequota/5xx/TLS/timeout/connection/invalidresponse. Diagnostickhôngechoproviderrawerrorvìcóthểchứakey. Timeoutnhắcrequestcóthểđãtínhphí. TestConnectionvalidatetextcomplete;khôngtựchứngminhstructuredschema.

## Tài liệu chính thức đã đối chiếu

- [OpenAI API Reference](https://developers.openai.com/api/reference/).
- [Migrate to Responses](https://developers.openai.com/api/docs/guides/migrate-to-responses):instructions/input,itemtypes,text.format.
- [Create response](https://developers.openai.com/api/reference/resources/responses/methods/create):status/output/max_output_tokens/SSE.
- [Structured outputs](https://developers.openai.com/api/docs/guides/structured-outputs):JSONSchema/refusal/incomplete.
- [List models](https://developers.openai.com/api/reference/resources/models/methods/list):data[].id.
- [Streaming responses](https://developers.openai.com/api/docs/guides/streaming-responses):typedevents/completed/error.
- [Microsoft DOT11_PHY_TYPE](https://learn.microsoft.com/en-us/windows/desktop/NativeWiFi/dot11-phy-type):HE10/EHT11displaymapping.

Truycập07/12/2026;đọcphầncontractliênquan,khôngclaimtoànbộAPIreference. Đây làtàiliệuprotocolOpenAI,khôngbằngchứngXingchihỗtrợmọichitiết. ChưalivetestXingchi;modelgpt-6.1-soltrongcấuhìnhngười dùngkhôngđượcmặcđịnhlàmodelOpenAIofficial.

AutomatedtestsđềuHTTPmock;cócasebothprotocol/reasoningbeforetext/SSE/refusal/incomplete/TOML/multipleproviders/headers/crossorigin/redirecterrors/noextraPOST. ChưađochấtlượngAIbằnghumanrubric,khôngclaimaccuracyimproved.


Application-specific ID uniqueness remains validated locally. The wire JSON schema omits uniqueItems to keep provider schema requirements narrow; this does not relax the local response validator or trigger a retry.
