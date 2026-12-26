# سكريبت فيديو CNC 419 (حوالي 4:45، الحد 5:00)

قبل ما تبدأ: اختار اليوزر `c.owner` وافتح صفحة **GRC and sign-off**.

## 1) من 0:00 لـ 0:30 — Intro
**الشاشة:** تاب **Assets and BIA**

> "دي الـ GRC platform في مشروع TRIAD، وهي مركز الـ governance في المشروع. فيها الـ asset register بتاع الشركة، وبتبعت الـ asset profiles للـ Red agent والـ Blue pipeline. القاعدة الأساسية: الـ AI بيقترح، والكود والإنسان هما اللي بيقرروا."

## 2) من 0:30 لـ 1:10 — Upload لقانون جديد
**الشاشة:** تاب **Regulations** > افتح "Upload a regulation" > الكود `UPLOADDEMO` > اختار `Documents\triad-saudi-run\PersonalDataProtectionLaw.pdf` > **Upload and read** > اقطع التسجيل > اكتب `SAPDPL` في خانة Regulation code تحت

> "هعمل upload لقانون حماية البيانات السعودي، وده قانون ما استخدمناهوش وإحنا بنبني السيستم. قراءته بتاخد وقت طويل، فأنا عملتله processing قبل كده. السيستم قسّمه لـ 43 article وطلّع منه 71 obligation. ومفيش obligation بيتقبل غير لو الـ quote بتاعه موجود في القانون word for word، واترفض 5."

## 3) من 1:10 لـ 1:50 — Mapping و Conflicts
**الشاشة:** جدول الـ mapping والـ gaps، وبعدين تاب **Conflicts**

> "كل obligation بيتعمله mapping مع الـ controls بتاعة الشركة. الـ links دي مجرد proposals ولسه محتاجة review من إنسان، فكلمة met مش معناها إننا compliant فعلاً. في الـ conflicts، إنسان بيقرا النصين ويقرر. أنا علّمت إن transfer البيانات برا البلد بين الـ GDPR والقانون المصري conflict حقيقي."

## 4) من 1:50 لـ 2:15 — Risk
**الشاشة:** تاب **Risk register** > غيّر الـ method

> "نفس الـ 8 scenarios بخمس risk methods، وكل method بتوريك الحسابات بتاعتها."

## 5) من 2:15 لـ 2:40 — Optimizer
**الشاشة:** تاب **Optimizer** > غيّر الـ budget

> "بنديله budget، وهو بيختار الـ safeguards اللي بتقلل أكبر قدر من الـ risk. الـ costs دي تقديرية مش حقيقية."

## 6) من 2:40 لـ 3:30 — BIA و Sign-off
**الشاشة:** تاب **Assets and BIA** ببيانات what-if > بعدين **Sign-off queue**

> "عندنا قاعدتين منفصلتين: الـ RTO زائد الـ WRT لازم يكون أقل من أو يساوي الـ MTD، والـ backup interval لازم يكون أقل من أو يساوي الـ RPO. البيانات هنا what-if synthetic علشان نوريكم الفشل. ومفيش أي treatment لـ risk من غير sign-off من الـ CISO، ومحدش يقدر يعمل approve لاقتراحه بنفسه."

## 7) من 3:30 لـ 4:30 — Live update
**الشاشة:** شغّل `send-finding.ps1` وبعدين `send-incident.ps1` > الـ risk register > **After-action review** (رقم الـ incident: `INC-EXR-20261225-001-01`)

> "لما الـ attack يتعمله verify، الـ risk بيزيد. ولما الـ Blue team يعمل containment، الـ residual risk بيقل، بس الـ vulnerability لسه موجودة. والـ after-action review بيقارن وقت الـ detection ووقت الـ containment بالـ targets بتاعتنا."

## 8) من 4:30 لـ 4:45 — Closing
**الشاشة:** أي صفحة أو الـ architecture diagram

> "الـ limitations: بنستخدم local model واحد صغير، والـ links لسه ما اتعملهاش review، والـ events دي demo data مش attack حقيقي من الـ lab."
