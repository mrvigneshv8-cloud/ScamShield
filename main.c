#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include <stdlib.h>
#include <time.h>

// ScamShield Student - Version 3.0

void convertToLowercase(char message[])
{
    for (int i = 0; message[i] != '\0'; i++)
        message[i] = (char)tolower((unsigned char)message[i]);
}

void clearInputBuffer()
{
    int ch;
    while ((ch = getchar()) != '\n' && ch != EOF) {}
}

int containsAny(const char *message, const char *keywords[], int count)
{
    for (int i = 0; i < count; i++)
    {
        if (strstr(message, keywords[i]) != NULL)
            return 1;
    }
    return 0;
}

void displayMenu()
{
    printf("\n========================================\n");
    printf("         SCAMSHIELD - STUDENT\n");
    printf("             VERSION 3.0\n");
    printf("========================================\n");
    printf("1. Check Suspicious Message\n");
    printf("2. Cyber Safety Tips\n");
    printf("3. View Scam History\n");
    printf("4. Exit\n");
    printf("========================================\n");
    printf("Enter your choice: ");
}

int selectCategory()
{
    int choice;

    printf("\n========== MESSAGE CATEGORY ==========\n");
    printf("1. SMS\n");
    printf("2. WhatsApp\n");
    printf("3. Email\n");
    printf("4. Job / Placement\n");
    printf("5. Other\n");
    printf("6. Social Media\n");
    printf("====================================\n");
    printf("Select category: ");

    if (scanf("%d", &choice) != 1)
    {
        clearInputBuffer();
        return 0;
    }

    clearInputBuffer();
    return choice;
}

// Check shortened URLs
int isShortenedURL(const char *url)
{
    const char *shorteners[] = {
        "bit.ly", "tinyurl.com", "t.co",
        "goo.gl", "ow.ly", "is.gd",
        "cutt.ly", "rb.gy", "shorturl.at"
    };

    return containsAny(url, shorteners, 9);
}

// Check suspicious URL keywords
int hasSuspiciousURLKeyword(const char *url)
{
    const char *keywords[] = {
        "login", "signin", "verify", "verification",
        "account", "bank", "secure", "update",
        "password", "otp", "kyc", "wallet",
        "payment", "free", "claim", "reward"
    };

    return containsAny(url, keywords, 16);
}

// Detect IPv4 address in URL
int isIPAddress(const char *url)
{
    char host[256];
    int dots = 0;
    int octet = 0;
    int octetCount = 0;
    int i = 0;

    const char *start = url;

    if (strncmp(start, "https://", 8) == 0)
        start += 8;
    else if (strncmp(start, "http://", 7) == 0)
        start += 7;
    else if (strncmp(start, "www.", 4) == 0)
        start += 4;

    while (*start != '\0' &&
           *start != '/' &&
           *start != '?' &&
           *start != '#' &&
           *start != ':')
    {
        if (i >= 255)
            return 0;

        host[i++] = *start++;
    }

    host[i] = '\0';

    for (int j = 0; host[j] != '\0'; j++)
    {
        if (isdigit((unsigned char)host[j]))
        {
            octet++;
            if (octet > 3)
                return 0;
        }
        else if (host[j] == '.')
        {
            if (octet == 0)
                return 0;

            dots++;
            octet = 0;
            octetCount++;
        }
        else
        {
            return 0;
        }
    }

    if (octet > 0)
        octetCount++;

    return (dots == 3 && octetCount == 4);
}

// Detect @ symbol
int hasAtSymbol(const char *url)
{
    return strchr(url, '@') != NULL;
}

// Detect suspicious domain extensions
int hasSuspiciousTLD(const char *url)
{
    const char *extensions[] = {
        ".xyz", ".top", ".click", ".zip",
        ".work", ".gq", ".tk", ".ml", ".cf"
    };

    return containsAny(url, extensions, 9);
}

// Find next URL in message
char *findNextURL(char *message, char *startPosition)
{
    char *http = strstr(startPosition, "http://");
    char *https = strstr(startPosition, "https://");
    char *www = strstr(startPosition, "www.");

    char *result = NULL;

    if (http != NULL)
        result = http;

    if (https != NULL && (result == NULL || https < result))
        result = https;

    if (www != NULL && (result == NULL || www < result))
        result = www;

    return result;
}
// Analyze URLs found inside a message
int analyzeURLs(char message[])
{
    int totalURLScore = 0;
    int urlCount = 0;
    char *position = message;

    printf("\n========== URL ANALYSIS ==========\n");

    while (1)
    {
        char *found = findNextURL(message, position);

        if (found == NULL)
            break;

        char url[512];
        int length = 0;

        while (found[length] != '\0' &&
               !isspace((unsigned char)found[length]) &&
               length < 500)
        {
            length++;
        }

        strncpy(url, found, length);
        url[length] = '\0';

        // Remove punctuation from the end of the URL
        while (length > 0 &&
               (url[length - 1] == '.' ||
                url[length - 1] == ',' ||
                url[length - 1] == '!' ||
                url[length - 1] == '?' ||
                url[length - 1] == ')' ||
                url[length - 1] == ']'))
        {
            url[length - 1] = '\0';
            length--;
        }

        if (length == 0)
        {
            position = found + 1;
            continue;
        }

        urlCount++;

        int currentScore = 0;

        printf("\nURL %d: %s\n", urlCount, url);

        // HTTPS check
        if (strncmp(url, "https://", 8) == 0)
        {
            printf("[+] HTTPS connection detected\n");
        }
        else
        {
            printf("[!] HTTP or unsecured URL detected (+10)\n");
            currentScore += 10;
        }

        // IP address check
        if (isIPAddress(url))
        {
            printf("[!] URL uses an IP address (+25)\n");
            currentScore += 25;
        }

        // URL shortener check
        if (isShortenedURL(url))
        {
            printf("[!] Shortened URL detected (+15)\n");
            currentScore += 15;
        }

        // Suspicious keywords check
        if (hasSuspiciousURLKeyword(url))
        {
            printf("[!] Suspicious URL keyword detected (+10)\n");
            currentScore += 10;
        }

        // @ symbol check
        if (hasAtSymbol(url))
        {
            printf("[!] '@' symbol detected in URL (+20)\n");
            currentScore += 20;
        }

        // Long URL check
        if (strlen(url) > 100)
        {
            printf("[!] Unusually long URL (+10)\n");
            currentScore += 10;
        }

        // Suspicious domain extension check
        if (hasSuspiciousTLD(url))
        {
            printf("[!] Suspicious domain extension (+10)\n");
            currentScore += 10;
        }

        if (currentScore > 100)
            currentScore = 100;

        printf("URL Risk Score: %d/100\n", currentScore);

        totalURLScore += currentScore;

        // Move to the next URL
        position = found + length;
    }

    if (urlCount == 0)
    {
        printf("No URLs detected in the message.\n");
        return 0;
    }

    printf("\nTotal URLs detected: %d\n", urlCount);

    if (totalURLScore > 100)
        totalURLScore = 100;

    printf("Combined URL Risk Score: %d/100\n",
           totalURLScore);

    return totalURLScore;
}
// Analyze suspicious message content
int analyzeMessage(char message[])
{
    int score = 0;

    convertToLowercase(message);

    printf("\n========== MESSAGE ANALYSIS ==========\n");

    // Registration and payment scams
    const char *payment[] = {
        "registration fee",
        "processing fee",
        "pay now",
        "advance payment",
        "deposit money",
        "payment required"
    };

    if (containsAny(message, payment, 6))
    {
        printf("[!] Payment-related scam indicator (+25)\n");
        score += 25;
    }

    // OTP and credentials
    const char *credentials[] = {
        "otp",
        "password",
        "pin",
        "passcode",
        "verification code"
    };

    if (containsAny(message, credentials, 5))
    {
        printf("[!] Credential or OTP request indicator (+30)\n");
        score += 30;
    }

    // Urgency
    const char *urgency[] = {
        "urgent",
        "immediately",
        "act now",
        "limited time",
        "expires today",
        "within 24 hours"
    };

    if (containsAny(message, urgency, 6))
    {
        printf("[!] Urgency or pressure detected (+15)\n");
        score += 15;
    }

    // Job scams
    const char *jobs[] = {
        "work from home",
        "daily salary",
        "easy money",
        "part time job",
        "job offer",
        "earn money"
    };

    if (containsAny(message, jobs, 6))
    {
        printf("[!] Suspicious job offer indicator (+15)\n");
        score += 15;
    }

    // Banking scams
    const char *banking[] = {
        "bank account",
        "account blocked",
        "debit card",
        "credit card",
        "bank details"
    };

    if (containsAny(message, banking, 5))
    {
        printf("[!] Banking-related indicator (+25)\n");
        score += 25;
    }

    // KYC scams
    const char *kyc[] = {
        "kyc update",
        "kyc expired",
        "update kyc",
        "verify kyc"
    };

    if (containsAny(message, kyc, 4))
    {
        printf("[!] KYC-related scam indicator (+25)\n");
        score += 25;
    }
    // Fake account security alerts
    const char *accountThreats[] = {
        "account suspended",
        "account temporarily disabled",
        "suspicious activity",
        "unauthorized login",
        "restore account",
        "security alert"
    };

    if (containsAny(message, accountThreats, 6))
    {
        printf("[!] Fake account security alert (+20)\n");
        score += 20;
    }

    // Fake parcel and delivery scams
    const char *deliveryScams[] = {
        "delivery failed",
        "parcel is pending",
        "package is held",
        "customs fee",
        "address confirmation",
        "delivery fee"
    };

    if (containsAny(message, deliveryScams, 6))
    {
        printf("[!] Suspicious delivery message (+15)\n");
        score += 15;
    }

    // Fake refund scams
    const char *refundScams[] = {
        "refund pending",
        "claim your refund",
        "refund approved",
        "refund processing",
        "money back",
        "refund fee"
    };

    if (containsAny(message, refundScams, 6))
    {
        printf("[!] Suspicious refund message (+20)\n");
        score += 20;
    }

    // Prize scams
    const char *prizes[] = {
        "you won",
        "winner",
        "lottery",
        "prize money",
        "free gift",
        "claim reward"
    };

    if (containsAny(message, prizes, 6))
    {
        printf("[!] Prize or lottery indicator (+20)\n");
        score += 20;
    }

    // Remote access scams
    const char *remoteAccess[] = {
        "anydesk",
        "teamviewer",
        "remote access",
        "screen sharing"
    };

    if (containsAny(message, remoteAccess, 4))
    {
        printf("[!] Remote access indicator (+25)\n");
        score += 25;
    }

    // Fake customer support
    const char *support[] = {
        "customer care",
        "customer support",
        "helpline",
        "refund support"
    };

    if (containsAny(message, support, 4))
    {
        printf("[!] Customer support impersonation indicator (+20)\n");
        score += 20;
    }

    // Link indicator
    const char *links[] = {
        "http://",
        "https://",
        "www."
    };

    if (containsAny(message, links, 3))
    {
        printf("[!] Message contains a link (+5)\n");
        score += 5;
    }

    // Limit score
    if (score > 100)
        score = 100;

    if (score == 0)
    {
        printf("No known suspicious keywords detected.\n");
    }

    printf("\nMessage Risk Score: %d/100\n", score);

    return score;
}
// Display safety recommendations
void displayRecommendations(int score)
{
    printf("\n========== SAFETY RECOMMENDATIONS ==========\n");

    if (score >= 50)
    {
        printf("[HIGH RISK]\n");
        printf("1. Do not click any links.\n");
        printf("2. Do not share OTP, PIN or passwords.\n");
        printf("3. Do not send money.\n");
        printf("4. Block and report the sender.\n");
        printf("5. Verify using the official website or app.\n");
    }
    else if (score >= 21)
    {
        printf("[MEDIUM RISK]\n");
        printf("1. Verify the sender carefully.\n");
        printf("2. Avoid suspicious links.\n");
        printf("3. Never share personal information.\n");
        printf("4. Check the offer through official sources.\n");
    }
    else
    {
        printf("[LOW RISK]\n");
        printf("1. No major indicators detected.\n");
        printf("2. Still verify unknown senders.\n");
        printf("3. Never share OTP or passwords.\n");
    }
}

// Cyber safety tips
void safetyTips()
{
    printf("\n========== CYBER SAFETY TIPS ==========\n");
    printf("1. Never share your OTP or password.\n");
    printf("2. Avoid clicking unknown links.\n");
    printf("3. Never pay fees for suspicious jobs.\n");
    printf("4. Verify messages from official sources.\n");
    printf("5. Enable two-factor authentication.\n");
    printf("6. Never install unknown APK files.\n");
    printf("7. Report cyber fraud immediately.\n");
    printf("======================================\n");
}

// Save scan report to a text file
void saveScanReport(char message[], int category,
                    int messageScore, int urlScore,
                    int finalScore)
{
    FILE *file = fopen("scan_report.txt", "a");

    if (file == NULL)
    {
        printf("\nError: Could not create scan report.\n");
        return;
    }

    time_t currentTime = time(NULL);
    struct tm *localTime = localtime(&currentTime);

    char timeString[100];

    strftime(timeString, sizeof(timeString),
             "%d-%m-%Y %I:%M:%S %p",
             localTime);

    char categoryName[30];

    switch (category)
    {
        case 1: strcpy(categoryName, "SMS"); break;
        case 2: strcpy(categoryName, "WhatsApp"); break;
        case 3: strcpy(categoryName, "Email"); break;
        case 4: strcpy(categoryName, "Job / Placement"); break;
        case 5: strcpy(categoryName, "Other"); break;
        case 6: strcpy(categoryName, "Social Media"); break;
        default: strcpy(categoryName, "Unknown"); break;
    }

    char riskLevel[20];

    if (finalScore >= 50)
        strcpy(riskLevel, "HIGH RISK");
    else if (finalScore >= 21)
        strcpy(riskLevel, "MEDIUM RISK");
    else
        strcpy(riskLevel, "LOW RISK");

    fprintf(file, "\n========================================\n");
    fprintf(file, "         SCAMSHIELD SCAN REPORT\n");
    fprintf(file, "========================================\n");
    fprintf(file, "Date and Time : %s\n", timeString);
    fprintf(file, "Category      : %s\n", categoryName);
    fprintf(file, "Message       : %s\n", message);
    fprintf(file, "Message Score : %d/100\n", messageScore);
    fprintf(file, "URL Score     : %d/100\n", urlScore);
    fprintf(file, "Final Score   : %d/100\n", finalScore);
    fprintf(file, "Risk Level    : %s\n", riskLevel);
    fprintf(file, "========================================\n\n");

    fclose(file);

    printf("\n[+] Scan report saved successfully!\n");
    printf("[+] File name: scan_report.txt\n");
}
// View previous scan reports
void viewScanHistory()
{
    FILE *file = fopen("scan_report.txt", "r");

    if (file == NULL)
    {
        printf("\nNo scan history available yet.\n");
        return;
    }

    char line[500];

    printf("\n========================================\n");
    printf("          SCAMSHIELD SCAN HISTORY\n");
    printf("========================================\n");

    while (fgets(line, sizeof(line), file) != NULL)
    {
        printf("%s", line);
    }

    fclose(file);

    printf("\n========================================\n");
}
// Main program
int main()
{
    int choice;
    char message[1000];
    char again;

    printf("\n");
    printf("========================================\n");
    printf("     SCAMSHIELD - STUDENT CYBER TOOL\n");
    printf("              VERSION 3.0\n");
    printf("========================================\n");

    do
    {
        displayMenu();

        if (scanf("%d", &choice) != 1)
        {
            clearInputBuffer();
            printf("\nInvalid input! Enter a number.\n");
            continue;
        }

        clearInputBuffer();

        if (choice == 1)
        {
            int category = selectCategory();

            if (category < 1 || category > 6)
            {
                printf("\nInvalid category!\n");
                continue;
            }

            printf("\nEnter the suspicious message:\n");

            if (fgets(message, sizeof(message), stdin) == NULL)
            {
                printf("Input error.\n");
                break;
            }

            message[strcspn(message, "\n")] = '\0';

            if (strlen(message) == 0)
            {
                printf("Message cannot be empty!\n");
                continue;
            }

            // Message analysis
            int messageScore = analyzeMessage(message);

            // URL analysis
            int urlScore = analyzeURLs(message);

            // Combined score
            int finalScore = messageScore + urlScore;

            if (finalScore > 100)
                finalScore = 100;

            printf("\n========================================\n");
            printf("          FINAL SCAM REPORT\n");
            printf("========================================\n");

            printf("Message Score : %d/100\n", messageScore);
            printf("URL Score     : %d/100\n", urlScore);
            printf("Final Score   : %d/100\n", finalScore);

            if (finalScore >= 50)
            {
                printf("\nRESULT: HIGH RISK\n");
            }
            else if (finalScore >= 21)
            {
                printf("\nRESULT: MEDIUM RISK\n");
            }
            else
            {
                printf("\nRESULT: LOW RISK\n");
            }

            displayRecommendations(finalScore);
            saveScanReport(message, category, messageScore, urlScore, finalScore);
           
            printf("\n========================================\n");

            printf("\nCheck another message? (y/n): ");
            scanf(" %c", &again);
            clearInputBuffer();
        }
        else if (choice == 2)
        {
            safetyTips();

            printf("\nReturn to menu? (y/n): ");
            scanf(" %c", &again);
            clearInputBuffer();
        }
        else if (choice == 3)
{
    viewScanHistory();

    printf("\nReturn to menu? (y/n): ");
    scanf(" %c", &again);
    clearInputBuffer();
}
else if (choice == 4)
{
    printf("\nThank you for using ScamShield!\n");
    printf("Stay alert. Stay safe online!\n");
    again = 'n';
}
        else
        {
            printf("\nInvalid choice! Please select 1, 2 or 3.\n");
            again = 'y';
        }

    } while (again == 'y' || again == 'Y');

    printf("\nScamShield closed successfully.\n");

    return 0;
}