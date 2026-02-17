# TENSOR

**TENSOR**: Reliable biomeTric tEchNologies to asSist Police authorities in cOmbating terrorism and oRganized crime

## Description

This project is part of the research and development supported by the **EU Horizon Europe** program. It aims to implement the first Biometrics Data Space ecosystem for sovereign and trustworthy cross-border data exchange. The Biometrics Data Space creates a secure ecosystem built on Data Spaces technology, designed to facilitate the safe sharing and exchange of biometric data in cross-border scenarios where international cooperation among foreign Law Enforcement Agencies (LEAs) and forensic agencies from different
countries is required. The proposed framework incorporates Privacy Enhancing Technologies (PETs), such as homomorphic encryption, to mitigate data protection issues. Additionally, large-scale data indexing is used to quickly and efficiently compare facial images of suspects with those stored remotely, ensuring no personal information is revealed during the search and matching process.  Furthermore, the system includes automated access rights control through Blockchain Smart Contracts, integrated within the Biometrics Data Space framework where data owners (e.g., any national forensic agency that maintains a list of suspects identified by their biometric data) define the data usage rules for the biometric data that is to be exchanged.

The work has received funding from the EU Horizon Europe research and innovation programme through the [**TENSOR** project](https://cordis.europa.eu/project/id/101073920) under Grant Agreement (GA) 101073920.

## Data Extraction Tool
The Data Extraction Tool extracts and decrypts data of interest from mobile device backups created with Samsung SmartSwitch. Then processes it by converting it into a format compatible with the TENSOR platform and the other TENSOR components.

Supported data types include:
- Application usage data
- Location data
- Wi-Fi connection logs
- User health data recorded by Samsung Health
- Browser data
- SMS and WhatsApp messages
- Images stored on the device

Samsung Smart Switch applies different encryption mechanisms depending on the data type. In addition, certain applications apply their own encryption before data is written to the backup (for example, Samsung Health uses additional encryption layers to protect health information).

The Data Extraction Tool implements the required routines to handle these encryption schemes and process the data, all within a single application designed for ease-of-use.

## Installation

```powershell
# 1) Clone the repository
git clone https://github.com/tensor-eu/digital-forensics-extensions
cd https://github.com/tensor-eu/digital-forensics-extensions

# 2) Install dependencies
pip install -r requirements.txt

# 3) Build executable 
pyinstaller --clean --onefile --add-data "assets;assets" .\data_extraction_tool.py

# Output will be in dist\data_extraction_tool.exe
```